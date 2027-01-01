from __future__ import annotations

import asyncio
import contextlib
import errno
import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch

import httpx
import pytest
from pydantic import ValidationError
from pytest_httpx import HTTPXMock

import pwned.offline_download as offline_download_module
from pwned._parsers import _md4
from pwned.client import HIBPError
from pwned.offline import OfflinePasswordsClient
from pwned.offline_download import (
    DEFAULT_INDEX_FILENAME,
    ETAG_CHECKPOINT_INTERVAL,
    MAX_PREFIX_EXCLUSIVE,
    DownloadStats,
    _load_etags,
    _load_index,
    _retry_delay,
    download_offline_db,
)
from pwned.passwords import BASE_URL

# The service never returns an empty range; a padded one has rows with a count of 0.
CLEAN_RANGE = "0" * 35 + ":0\n"


def _sha1_hex(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def _ntlm_hex(password: str) -> str:
    return _md4(password.encode("utf-16-le")).upper()


class TestConstantsAndModels:
    def test_max_prefix_exclusive(self) -> None:
        assert MAX_PREFIX_EXCLUSIVE == 0x100000
        assert MAX_PREFIX_EXCLUSIVE == 1_048_576

    def test_default_index_filename(self) -> None:
        assert DEFAULT_INDEX_FILENAME == ".pwned-index.json"
        assert ETAG_CHECKPOINT_INTERVAL == 32_768

    def test_retry_delay_capped_without_overflow(self) -> None:
        assert [_retry_delay(i) for i in range(6)] == [0.5, 1.0, 2.0, 4.0, 8.0, 10.0]
        assert _retry_delay(1024) == 10.0
        assert _retry_delay(10_000) == 10.0

    def test_download_stats_model(self, tmp_path: Path) -> None:
        db_path = str(tmp_path / "db.txt")
        stats = DownloadStats(
            prefixes_total=10,
            prefixes_downloaded=7,
            prefixes_cached=3,
            hashes_written=42,
            elapsed_seconds=1.25,
            output_path=db_path,
        )
        assert stats.ntlm is False
        assert stats.directory is False
        assert stats.ranges_per_second == 0.0
        assert stats.prefixes_total == 10
        assert stats.hashes_written == 42

        dir_stats = DownloadStats(
            prefixes_total=10,
            prefixes_downloaded=10,
            prefixes_cached=0,
            hashes_written=100,
            elapsed_seconds=2.0,
            ranges_per_second=5.0,
            output_path=str(tmp_path / "db_dir"),
            directory=True,
        )
        assert dir_stats.directory is True
        assert dir_stats.ranges_per_second == 5.0

        with pytest.raises(ValidationError):
            DownloadStats(
                prefixes_total=-1,
                prefixes_downloaded=0,
                prefixes_cached=0,
                hashes_written=0,
                elapsed_seconds=0.0,
                output_path=db_path,
            )

        with pytest.raises(ValidationError):
            DownloadStats(
                prefixes_total=1,
                prefixes_downloaded=1,
                prefixes_cached=0,
                hashes_written=1,
                elapsed_seconds=0.0,
                ranges_per_second=-0.5,
                output_path=db_path,
            )


class TestInputValidation:
    @pytest.mark.parametrize("concurrency", [0, -1, -10])
    def test_invalid_concurrency_raises(self, tmp_path: Path, concurrency: int) -> None:
        async def run() -> None:
            await download_offline_db(tmp_path / "db.txt", concurrency=concurrency)

        with pytest.raises(ValueError, match="concurrency must be at least 1"):
            asyncio.run(run())

    def test_invalid_max_retries_raises(self, tmp_path: Path) -> None:
        async def run() -> None:
            await download_offline_db(tmp_path / "db.txt", max_retries=-1)

        with pytest.raises(ValueError, match="max_retries must be non-negative"):
            asyncio.run(run())

    @pytest.mark.parametrize(
        ("start_prefix", "end_prefix"),
        [
            (-1, 10),
            (0, MAX_PREFIX_EXCLUSIVE + 1),
            (5, 5),
            (10, 5),
        ],
    )
    def test_invalid_prefix_range_raises(
        self, tmp_path: Path, start_prefix: int, end_prefix: int
    ) -> None:
        async def run() -> None:
            await download_offline_db(
                tmp_path / "db.txt",
                start_prefix=start_prefix,
                end_prefix=end_prefix,
            )

        with pytest.raises(ValueError, match="prefix"):
            asyncio.run(run())


class TestOverwriteBehavior:
    def test_overwrite_false_raises_when_output_exists_without_http_or_side_effects(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output = tmp_path / "existing.txt"
        output.write_text("original content", encoding="utf-8")
        work_dir = output.parent / f".{output.name}.part"
        marker = work_dir / "marker.txt"
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("keep", encoding="utf-8")

        async def run() -> None:
            await download_offline_db(
                output,
                start_prefix=0,
                end_prefix=2,
                resume=False,
                overwrite=False,
            )

        with pytest.raises(
            FileExistsError,
            match=r"Output file already exists:.*--overwrite",
        ):
            asyncio.run(run())

        assert httpx_mock.get_requests() == []
        assert output.read_text(encoding="utf-8") == "original content"
        assert marker.read_text(encoding="utf-8") == "keep"

    def test_overwrite_false_succeeds_when_output_does_not_exist(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", text=f"{'A' * 35}:5\n")
        output = tmp_path / "fresh.txt"

        async def run() -> DownloadStats:
            return await download_offline_db(
                output,
                start_prefix=0,
                end_prefix=1,
                overwrite=False,
            )

        stats = asyncio.run(run())
        assert stats.prefixes_downloaded == 1
        assert stats.hashes_written == 1
        assert output.read_bytes() == f"00000{'A' * 35}:5\r\n".encode("ascii")

    def test_overwrite_true_replaces_existing_file(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", text=f"{'B' * 35}:9\n")
        output = tmp_path / "existing.txt"
        output.write_text("stale content", encoding="utf-8")

        async def run() -> DownloadStats:
            return await download_offline_db(
                output,
                start_prefix=0,
                end_prefix=1,
                overwrite=True,
            )

        stats = asyncio.run(run())
        assert stats.prefixes_downloaded == 1
        assert stats.hashes_written == 1
        assert output.read_bytes() == f"00000{'B' * 35}:9\r\n".encode("ascii")

    @pytest.mark.parametrize("overwrite", [False, True])
    def test_single_file_mode_raises_is_a_directory_error_when_output_is_dir(
        self, tmp_path: Path, httpx_mock: HTTPXMock, overwrite: bool
    ) -> None:
        existing_dir = tmp_path / "existing_dir"
        existing_dir.mkdir()

        async def run() -> None:
            await download_offline_db(
                existing_dir,
                start_prefix=0,
                end_prefix=1,
                overwrite=overwrite,
            )

        with pytest.raises(IsADirectoryError, match="Output path is a directory:"):
            asyncio.run(run())

        assert httpx_mock.get_requests() == []


class TestBasicDownloadAndOfflineIntegration:
    def test_sha1_download_sorts_normalizes_and_works_with_offline_client(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        pw_digest = _sha1_hex("password")
        pw_prefix_int = int(pw_digest[:5], 16)
        pw_suffix = pw_digest[5:]
        next_prefix = f"{pw_prefix_int + 1:05X}"

        # Intentionally unsorted, lowercase suffixes, plus padded :0 entry to strip.
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/{pw_prefix_int:05X}",
            text=(f"{pw_suffix.lower()}:3861493\r\n{'0' * 35}:5\n{'F' * 35}:0\n"),
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/{next_prefix}",
            text=f"{'A' * 35}:12\n",
        )

        output = tmp_path / "nested" / "sha1.txt"
        progress_events: list[tuple[int, int]] = []

        async def run() -> DownloadStats:
            return await download_offline_db(
                output,
                start_prefix=pw_prefix_int,
                end_prefix=pw_prefix_int + 2,
                user_agent="custom-agent/1.0",
                on_progress=lambda done, total: progress_events.append((done, total)),
            )

        stats = asyncio.run(run())

        assert stats.prefixes_total == 2
        assert stats.prefixes_downloaded == 2
        assert stats.prefixes_cached == 0
        assert stats.hashes_written == 3
        assert stats.elapsed_seconds >= 0.0
        assert stats.output_path == str(output)
        assert stats.ntlm is False

        # Progress callback fired for each completed prefix.
        assert len(progress_events) == 2
        assert sorted(progress_events) == [(1, 2), (2, 2)]

        # Work directory cleaned up when etag_cache_path is None.
        work_dir = output.parent / f".{output.name}.part"
        assert not work_dir.exists()

        # Verify CRLF sorted output format.
        expected_lines = sorted(
            [
                f"{pw_prefix_int:05X}{'0' * 35}:5",
                f"{pw_digest}:3861493",
                f"{next_prefix}{'A' * 35}:12",
            ]
        )
        assert output.read_bytes() == ("\r\n".join(expected_lines) + "\r\n").encode("ascii")

        # Verify custom User-Agent header sent.
        requests = httpx_mock.get_requests()
        assert all(req.headers["User-Agent"] == "custom-agent/1.0" for req in requests)

        # End-to-end verification with OfflinePasswordsClient.
        with OfflinePasswordsClient(output, allow_partial=True) as client:
            assert client.check_password("password") == 3861493
            assert client.is_pwned("password") is True
            assert client.check_hash(f"{next_prefix}{'A' * 35}") == 12
            assert client.check_password("definitely-not-in-db") == 0

    def test_ntlm_download_and_offline_client(self, tmp_path: Path, httpx_mock: HTTPXMock) -> None:
        ntlm_digest = _ntlm_hex("letmein")
        prefix_int = int(ntlm_digest[:5], 16)
        suffix = ntlm_digest[5:]

        httpx_mock.add_response(
            url=httpx.URL(f"{BASE_URL}/range/{prefix_int:05X}", params={"mode": "ntlm"}),
            text=f"{suffix}:9001\n",
        )

        output = tmp_path / "ntlm.txt"

        async def run() -> DownloadStats:
            return await download_offline_db(
                output,
                ntlm=True,
                start_prefix=prefix_int,
                end_prefix=prefix_int + 1,
            )

        stats = asyncio.run(run())

        assert stats.ntlm is True
        assert stats.hashes_written == 1
        assert stats.prefixes_downloaded == 1

        with OfflinePasswordsClient(output, ntlm=True, allow_partial=True) as client:
            assert client.check_password("letmein") == 9001
            assert client.check_password("other") == 0

    def test_empty_shards_produce_empty_output_file(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", text=CLEAN_RANGE)
        httpx_mock.add_response(url=f"{BASE_URL}/range/00001", text=f"{'0' * 35}:0\n")

        output = tmp_path / "empty.txt"

        async def run() -> DownloadStats:
            return await download_offline_db(output, start_prefix=0, end_prefix=2)

        stats = asyncio.run(run())
        assert stats.hashes_written == 0
        assert output.read_bytes() == b""
        with OfflinePasswordsClient(output, allow_partial=True) as client:
            assert client.check_password("password") == 0

    def test_ranges_per_second_computed_from_elapsed(
        self, tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for i in range(3):
            httpx_mock.add_response(url=f"{BASE_URL}/range/{i:05X}", text=f"{'A' * 35}:1\n")

        ticks = iter([100.0, 102.0])
        monkeypatch.setattr(
            offline_download_module,
            "time",
            SimpleNamespace(monotonic=lambda: next(ticks)),
        )

        output = tmp_path / "timed.txt"

        async def run() -> DownloadStats:
            return await download_offline_db(output, start_prefix=0, end_prefix=3)

        stats = asyncio.run(run())
        assert stats.elapsed_seconds == 2.0
        assert stats.ranges_per_second == 1.5
        assert stats.directory is False

    def test_ranges_per_second_zero_when_elapsed_is_zero(
        self, tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", text=f"{'A' * 35}:1\n")
        monkeypatch.setattr(
            offline_download_module,
            "time",
            SimpleNamespace(monotonic=lambda: 42.0),
        )

        output = tmp_path / "zero_elapsed.txt"

        async def run() -> DownloadStats:
            return await download_offline_db(output, start_prefix=0, end_prefix=1)

        stats = asyncio.run(run())
        assert stats.elapsed_seconds == 0.0
        assert stats.ranges_per_second == 0.0


class TestResumeAndETags:
    @pytest.mark.parametrize("directory", [False, True])
    def test_bad_refresh_keeps_existing_data(
        self, tmp_path: Path, httpx_mock: HTTPXMock, directory: bool
    ) -> None:
        target = tmp_path / "dump"
        httpx_mock.add_response(text="A" * 35 + ":7\n")
        httpx_mock.add_response(html="<html>Maintenance</html>")
        asyncio.run(download_offline_db(target, directory=directory, end_prefix=1))
        with pytest.raises(HIBPError):
            asyncio.run(download_offline_db(target, directory=directory, end_prefix=1))
        with OfflinePasswordsClient(target) as reader:
            assert reader.check_hash("00000" + "A" * 35) == 7

    @pytest.mark.parametrize("directory", [False, True])
    def test_untagged_replacement_drops_previous_etag(
        self, tmp_path: Path, httpx_mock: HTTPXMock, directory: bool
    ) -> None:
        target = tmp_path / "dump"
        tags = tmp_path / "tags.json"
        httpx_mock.add_response(text="A" * 35 + ":7\n", headers={"ETag": '"v1"'})
        httpx_mock.add_response(text="A" * 35 + ":1\n")
        httpx_mock.add_response(text="A" * 35 + ":7\n")
        for _ in range(3):
            asyncio.run(
                download_offline_db(target, directory=directory, end_prefix=1, etag_cache_path=tags)
            )
        _, second, third = httpx_mock.get_requests()
        assert second.headers["If-None-Match"] == '"v1"'
        assert "If-None-Match" not in third.headers

    @pytest.mark.parametrize("indexed", [False, True])
    def test_interrupted_mode_change_keeps_original_directory(
        self, tmp_path: Path, httpx_mock: HTTPXMock, indexed: bool
    ) -> None:
        target = tmp_path / "ranges"
        httpx_mock.add_response(text="A" * 35 + ":7\n", headers={"ETag": '"v1"'}, is_reusable=True)
        asyncio.run(download_offline_db(target, directory=True, end_prefix=2))
        if not indexed:
            (target / DEFAULT_INDEX_FILENAME).unlink()
        before = {p.name: p.read_bytes() for p in target.iterdir()}
        httpx_mock.add_response(text="B" * 27 + ":1\n")
        httpx_mock.add_response(status_code=503)
        with pytest.raises(HIBPError):
            asyncio.run(
                download_offline_db(
                    target,
                    directory=True,
                    force=True,
                    ntlm=True,
                    end_prefix=2,
                    concurrency=1,
                    max_retries=0,
                )
            )
        assert {p.name: p.read_bytes() for p in target.iterdir()} == before
        with OfflinePasswordsClient(target) as reader:
            assert reader.check_hash("00000" + "A" * 35) == 7

    def test_conversion_rejects_directory_in_place_of_shard(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        target = tmp_path / "ranges"
        collision = target / "00001.txt"
        collision.mkdir(parents=True)
        (collision / "notes").write_text("keep")
        (target / DEFAULT_INDEX_FILENAME).write_text('{"mode":"sha1","etags":{}}')
        (target / "00000.txt").write_text("A" * 35 + ":7\n")
        httpx_mock.add_response(text="B" * 27 + ":2\n", is_reusable=True, is_optional=True)

        with pytest.raises(OSError):
            asyncio.run(
                download_offline_db(target, directory=True, ntlm=True, force=True, end_prefix=2)
            )
        assert (collision / "notes").read_text() == "keep"
        assert (target / "00000.txt").read_text() == "A" * 35 + ":7\n"
        assert _load_index(target / DEFAULT_INDEX_FILENAME) == ({}, "sha1")

    @pytest.mark.parametrize("collision", ["index", "symlink"])
    def test_conversion_rejects_conflicting_destinations(
        self, tmp_path: Path, httpx_mock: HTTPXMock, collision: str
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        shard = target / "00000.txt"
        shard.write_text("A" * 35 + ":7\n")
        output = target
        if collision == "symlink":
            output = tmp_path / "link"
            try:
                output.symlink_to(target, target_is_directory=True)
            except OSError:
                pytest.skip("Directory symlinks unavailable")
        httpx_mock.add_response(text="B" * 27 + ":2\n", is_optional=True)
        with pytest.raises((ValueError, OSError)):
            asyncio.run(
                download_offline_db(
                    output,
                    directory=True,
                    ntlm=True,
                    force=True,
                    end_prefix=1,
                    etag_cache_path=shard if collision == "index" else None,
                )
            )
        assert shard.read_text() == "A" * 35 + ":7\n"
        assert output.samefile(target)

    @pytest.mark.parametrize("alias", ["absolute", "parent", "symlink"])
    @pytest.mark.parametrize("ntlm", [False, True])
    def test_aliased_etag_index_cannot_replace_a_range(
        self,
        tmp_path: Path,
        httpx_mock: HTTPXMock,
        monkeypatch: pytest.MonkeyPatch,
        alias: str,
        ntlm: bool,
    ) -> None:
        monkeypatch.chdir(tmp_path)
        output = Path("ranges")
        output.mkdir()
        shard = output / "00000.txt"
        before = "A" * 35 + ":7\n"
        shard.write_text(before)
        if alias == "absolute":
            parent = output.absolute()
        elif alias == "parent":
            Path("sibling").mkdir()
            parent = Path("sibling") / ".." / output
        else:
            parent = Path("link")
            try:
                parent.symlink_to(output, target_is_directory=True)
            except OSError:
                pytest.skip("Directory symlinks unavailable")
        suffix = "B" * (27 if ntlm else 35)
        httpx_mock.add_response(text=suffix + ":2\n", is_optional=True)

        with pytest.raises(ValueError, match="ETag index cannot replace a hash range"):
            asyncio.run(
                download_offline_db(
                    output,
                    directory=True,
                    ntlm=ntlm,
                    force=True,
                    end_prefix=1,
                    etag_cache_path=parent / shard.name,
                )
            )

        assert httpx_mock.get_requests() == []
        assert shard.read_text() == before

    @pytest.mark.parametrize("index_parent", ["RANGES", "RANGES/missing/.."])
    @pytest.mark.parametrize("existing", [False, True])
    def test_case_aliased_etag_index_cannot_replace_a_range(
        self,
        tmp_path: Path,
        httpx_mock: HTTPXMock,
        monkeypatch: pytest.MonkeyPatch,
        index_parent: str,
        existing: bool,
    ) -> None:
        monkeypatch.chdir(tmp_path)
        Path("probe").mkdir()
        if not Path("PROBE").is_dir():
            pytest.skip("Case-insensitive filesystem required")
        output = Path("ranges")
        shard = output / "00000.txt"
        before = "A" * 35 + ":7\n"
        if existing:
            output.mkdir()
            shard.write_text(before)
        suffix = "B" * (27 if existing else 35)
        httpx_mock.add_response(text=suffix + ":2\n", is_optional=True)

        with pytest.raises(ValueError, match="ETag index cannot replace a hash range"):
            asyncio.run(
                download_offline_db(
                    output,
                    directory=True,
                    ntlm=existing,
                    force=True,
                    end_prefix=1,
                    etag_cache_path=Path(index_parent) / "00000.TXT",
                )
            )

        assert httpx_mock.get_requests() == []
        if existing:
            assert shard.read_text() == before
        else:
            assert not shard.exists()

    def test_conversion_of_dot_is_rejected_before_download(
        self, tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        (target / DEFAULT_INDEX_FILENAME).write_text('{"mode":"sha1","etags":{}}')
        (target / "00000.txt").write_text("A" * 35 + ":7\n")
        before = {p.name: p.read_bytes() for p in target.iterdir()}
        monkeypatch.chdir(target)
        httpx_mock.add_response(text="B" * 27 + ":2\n", is_optional=True)

        with pytest.raises(ValueError, match="from the parent directory"):
            asyncio.run(
                download_offline_db(Path("."), directory=True, ntlm=True, force=True, end_prefix=1)
            )

        assert httpx_mock.get_requests() == []
        assert Path.cwd().samefile(target)
        assert {p.name: p.read_bytes() for p in target.iterdir()} == before

    @pytest.mark.skipif(os.name == "nt", reason="Windows cannot remove the active cwd")
    def test_dot_reader_cannot_open_a_partially_removed_backup(
        self, tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "previous"  # An ordinary directory with the backup's basename.
        target.mkdir()
        (target / "00000.txt").write_text("A" * 35 + ":7\n")
        httpx_mock.add_response(text="B" * 27 + ":2\n")
        rmdir = Path.rmdir
        checked = False

        def before_removal(path: Path) -> None:
            nonlocal checked
            if path.samefile("."):
                checked = True
                with pytest.raises(OSError, match="unavailable"):
                    OfflinePasswordsClient(".")
                case_alias = path.with_name(path.name.upper())
                if case_alias.exists():
                    with pytest.raises(OSError, match="unavailable"):
                        OfflinePasswordsClient(case_alias)
            rmdir(path)

        with monkeypatch.context() as patch:
            patch.chdir(target)
            patch.setattr(Path, "rmdir", before_removal)
            with OfflinePasswordsClient(".") as reader:
                assert reader.check_hash("00000" + "A" * 35) == 7
            asyncio.run(
                download_offline_db(target, directory=True, ntlm=True, force=True, end_prefix=1)
            )
        assert checked
        with OfflinePasswordsClient(target, ntlm=True) as reader:
            assert reader.check_hash("00000" + "B" * 27) == 2

    def test_conversion_never_exposes_mixed_shards(
        self, tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "ranges"
        httpx_mock.add_response(text="A" * 35 + ":7\n", is_reusable=True)
        asyncio.run(download_offline_db(target, directory=True, end_prefix=2))
        (target / "notes").mkdir()
        (target / "notes" / "keep").write_text("unrelated")
        httpx_mock.add_response(text="B" * 27 + ":2\n", is_reusable=True)
        seen = set()
        original = os.replace

        with OfflinePasswordsClient(target) as previous:

            def observe(src: str | Path, dst: str | Path) -> None:
                original(src, dst)
                if not target.exists():
                    with pytest.raises(OSError):
                        previous.check_hash("00000" + "A" * 35)
                    return
                _, mode = _load_index(target / DEFAULT_INDEX_FILENAME)
                ntlm = mode == "ntlm"
                with OfflinePasswordsClient(target, ntlm=ntlm) as reader:
                    for prefix in ("00000", "00001"):
                        count = reader.check_hash(prefix + ("B" * 27 if ntlm else "A" * 35))
                        seen.add((mode, count))

            monkeypatch.setattr(os, "replace", observe)
            asyncio.run(
                download_offline_db(target, directory=True, ntlm=True, force=True, end_prefix=2)
            )
            assert seen == {("sha1", 7), ("ntlm", 2)}
            with pytest.raises(OSError, match="reopen"):
                previous.check_hash("00000" + "A" * 35)
        assert (target / "notes" / "keep").read_text() == "unrelated"

    @pytest.mark.parametrize("phase", ["restore", "switch", "cleanup"])
    def test_conversion_keeps_unrelated_data_even_if_rollback_fails(
        self, tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch, phase: str
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        (target / "00000.txt").write_text("A" * 35 + ":7\n")
        notes = target / "notes"
        if phase == "restore":
            notes.write_text("unrelated")
        original = os.replace
        restore = offline_download_module._rename_without_replacement
        failed = False
        parked: Path

        def replace(src: str | Path, dst: str | Path) -> None:
            nonlocal failed, parked
            if Path(src) == target:
                parked = Path(dst)
                if phase == "switch":
                    notes.write_text("unrelated")
                    os.utime(target, (100, 100))
            if Path(dst) == target and not failed:
                if phase == "restore":
                    failed = True
                    raise OSError("cannot publish")
                if phase == "cleanup":
                    (parked / "notes").write_text("unrelated")
            original(src, dst)

        def recover(src: Path, dst: Path) -> None:
            if failed and src.name == "notes":
                raise OSError("cannot restore notes")
            restore(src, dst)

        monkeypatch.setattr(os, "replace", replace)
        monkeypatch.setattr(offline_download_module, "_rename_without_replacement", recover)
        httpx_mock.add_response(text="B" * 27 + ":2\n")
        with pytest.raises(OSError):
            asyncio.run(
                download_offline_db(target, directory=True, ntlm=True, force=True, end_prefix=1)
            )
        assert [p.read_text() for p in tmp_path.rglob("notes")] == ["unrelated"]
        if phase == "switch":
            assert (target / "00000.txt").read_text() == "A" * 35 + ":7\n"

    def test_conversion_preserves_noncanonical_names(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        (target / DEFAULT_INDEX_FILENAME).write_text('{"mode":"sha1","etags":{}}')
        other = target / "00000.TXT"
        other.write_text("A" * 35 + ":7\n")
        httpx_mock.add_response(text="B" * 27 + ":2\n")
        download = download_offline_db(target, directory=True, ntlm=True, force=True, end_prefix=1)
        if (target / "00000.txt").exists():  # Case-insensitive filesystem.
            with pytest.raises(OSError):
                asyncio.run(download)
        else:
            asyncio.run(download)
        assert other.read_text() == "A" * 35 + ":7\n"

    def test_conversion_rejects_case_distinct_ranges_without_changing_either(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        original = target / "0000A.txt"
        other = target / "0000a.txt"
        original.write_text("A" * 35 + ":7\n")
        if other.exists():
            pytest.skip("Case-sensitive filesystem required")
        other.write_text("unrelated notes")
        index = target / DEFAULT_INDEX_FILENAME
        index.write_text('{"mode":"sha1","etags":{}}')
        httpx_mock.add_response(text="B" * 27 + ":2\n", is_optional=True)
        with pytest.raises(ValueError, match="Duplicate.*0000A"):
            asyncio.run(
                download_offline_db(
                    target, directory=True, ntlm=True, force=True, start_prefix=10, end_prefix=11
                )
            )
        assert httpx_mock.get_requests() == []
        assert original.read_text() == "A" * 35 + ":7\n"
        assert other.read_text() == "unrelated notes"
        assert _load_index(index) == ({}, "sha1")
        assert list(tmp_path.iterdir()) == [target]

    @pytest.mark.parametrize("contents", ["notes\n", "A" * 35 + ":7\nnotes\n", ""])
    def test_conversion_rejects_unrecognized_lowercase_file(
        self, tmp_path: Path, httpx_mock: HTTPXMock, contents: str
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        notes = target / "0000a.txt"
        notes.write_text(contents)
        index = target / DEFAULT_INDEX_FILENAME
        index.write_text('{"mode":"sha1","etags":{}}')
        httpx_mock.add_response(text="B" * 27 + ":2\n", is_optional=True)
        with pytest.raises(ValueError, match="0000a.txt"):
            asyncio.run(
                download_offline_db(
                    target,
                    directory=True,
                    ntlm=True,
                    force=True,
                    overwrite=False,
                    start_prefix=10,
                    end_prefix=11,
                )
            )
        assert httpx_mock.get_requests() == []
        assert notes.read_text() == contents
        assert _load_index(index) == ({}, "sha1")
        assert list(tmp_path.iterdir()) == [target]

    @pytest.mark.parametrize("ntlm", [False, True])
    @pytest.mark.parametrize("filename", ["0000a.txt", "0000A.TXT"])
    def test_in_place_refresh_cannot_overwrite_noncanonical_file(
        self, tmp_path: Path, httpx_mock: HTTPXMock, ntlm: bool, filename: str
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        index = target / DEFAULT_INDEX_FILENAME
        index.write_text('{"mode":"sha1","etags":{}}')
        other = target / filename
        other.write_text("A" * (27 if ntlm else 35) + ":7\nnotes\n")
        canonical = target / "0000A.txt"
        if not canonical.exists() and filename.endswith(".TXT") and not ntlm:
            # On a case-sensitive volume the unrelated uppercase extension is distinct.
            httpx_mock.add_response(text="B" * 35 + ":2\n")
            asyncio.run(download_offline_db(target, directory=True, start_prefix=10, end_prefix=11))
            assert canonical.read_text() == "B" * 35 + ":2\n"
            assert other.read_text() == "A" * 35 + ":7\nnotes\n"
            return
        before = {p.name: p.read_bytes() for p in target.iterdir()}
        httpx_mock.add_response(text="B" * (27 if ntlm else 35) + ":2\n", is_optional=True)

        with pytest.raises(ValueError):
            asyncio.run(
                download_offline_db(
                    target,
                    directory=True,
                    ntlm=ntlm,
                    overwrite=False,
                    start_prefix=10,
                    end_prefix=11,
                )
            )
        assert {p.name: p.read_bytes() for p in target.iterdir()} == before
        assert httpx_mock.get_requests() == []

    @pytest.mark.parametrize("edit", [False, True])
    def test_in_place_refresh_of_valid_lowercase_alias(
        self, tmp_path: Path, httpx_mock: HTTPXMock, edit: bool
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        alias = target / "0000a.txt"
        alias.write_text("A" * 35 + ":7\n")
        canonical = target / "0000A.txt"
        if not canonical.exists():
            pytest.skip("Case-insensitive filesystem required")
        # An unrelated noncanonical path outside the refresh must be left alone.
        untouched = target / "0000b.txt"
        untouched.write_text("other notes")

        def get_range(_: httpx.Request) -> httpx.Response:
            if edit:
                alias.write_text("notes added during refresh")
            return httpx.Response(200, text="B" * 35 + ":2\n")

        httpx_mock.add_callback(get_range)
        download = download_offline_db(target, directory=True, start_prefix=10, end_prefix=11)
        if edit:
            with pytest.raises(OSError, match="range changed during refresh"):
                asyncio.run(download)
            assert alias.read_text() == "notes added during refresh"
        else:
            asyncio.run(download)
            assert canonical.read_text() == "B" * 35 + ":2\n"
        assert untouched.read_text() == "other notes"

    @pytest.mark.parametrize("existing", [False, True])
    def test_refresh_preserves_alias_created_during_the_request(
        self, tmp_path: Path, httpx_mock: HTTPXMock, existing: bool
    ) -> None:
        probe = tmp_path / "probe"
        probe.mkdir()
        if not (tmp_path / "PROBE").exists():
            pytest.skip("Case-insensitive filesystem required")
        target = tmp_path.resolve() / "ranges"
        target.mkdir()
        canonical = target / "0000A.txt"
        if existing:
            canonical.write_text("A" * 35 + ":7\n")
        (target / DEFAULT_INDEX_FILENAME).write_text('{"mode":"sha1","etags":{}}')
        alias = target / "0000a.txt"

        def get_range(_: httpx.Request) -> httpx.Response:
            canonical.unlink(missing_ok=True)
            alias.write_text("notes created during the request")
            return httpx.Response(200, text="B" * 35 + ":2\n")

        httpx_mock.add_callback(get_range)
        with pytest.raises(OSError):
            asyncio.run(download_offline_db(target, directory=True, start_prefix=10, end_prefix=11))
        assert alias.read_text() == "notes created during the request"

    @pytest.mark.parametrize("existing", [False, True])
    def test_refresh_preserves_file_arriving_before_its_request(
        self, tmp_path: Path, httpx_mock: HTTPXMock, existing: bool
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        (target / DEFAULT_INDEX_FILENAME).write_text('{"mode":"sha1","etags":{}}')
        canonical = target / "0000A.txt"
        alias = target / "0000a.txt"
        if existing:
            canonical.write_text("A" * 35 + ":7\n")
        arriving = alias if alias.exists() else canonical

        def get_first_range(_: httpx.Request) -> httpx.Response:
            canonical.unlink(missing_ok=True)
            arriving.write_text("notes created by another writer")
            return httpx.Response(200, text="B" * 35 + ":2\n")

        httpx_mock.add_callback(get_first_range, url=f"{BASE_URL}/range/00009")
        httpx_mock.add_response(
            text="C" * 35 + ":3\n", url=f"{BASE_URL}/range/0000A", is_optional=True
        )

        with pytest.raises(OSError, match="Offline range changed during refresh"):
            asyncio.run(
                download_offline_db(
                    target,
                    directory=True,
                    overwrite=False,
                    concurrency=1,
                    start_prefix=9,
                    end_prefix=11,
                )
            )
        assert arriving.read_text() == "notes created by another writer"
        assert len(httpx_mock.get_requests()) == 1

    @pytest.mark.parametrize("queued", [False, True])
    def test_refresh_respects_removal_before_or_during_a_request(
        self, tmp_path: Path, httpx_mock: HTTPXMock, queued: bool
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        shard = target / "00001.txt"
        shard.write_text("A" * 35 + ":7\n")
        (target / DEFAULT_INDEX_FILENAME).write_text('{"mode":"sha1","etags":{"00001":"v1"}}')

        def remove_shard(request: httpx.Request) -> httpx.Response:
            shard.unlink()
            if queued:
                assert request.url.path.endswith("00000")
                return httpx.Response(200, text="B" * 35 + ":2\n")
            assert request.headers["If-None-Match"] == "v1"
            return httpx.Response(304)

        httpx_mock.add_callback(remove_shard)
        with pytest.raises(OSError, match="during refresh"):
            asyncio.run(
                download_offline_db(
                    target,
                    directory=True,
                    concurrency=1,
                    start_prefix=0 if queued else 1,
                    end_prefix=2,
                )
            )
        assert not shard.exists()
        assert len(httpx_mock.get_requests()) == 1

    def test_refresh_refuses_a_directory_in_place_of_a_range(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        target = tmp_path / "ranges"
        other = target / "00000.txt"
        other.mkdir(parents=True)
        with pytest.raises(OSError, match="regular file"):
            asyncio.run(download_offline_db(target, directory=True, end_prefix=1))
        assert other.is_dir()
        assert httpx_mock.get_requests() == []

    def test_refresh_publishes_new_shard_when_hard_links_are_unavailable(
        self, tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if os.name == "nt":
            pytest.skip("Windows uses exclusive rename directly")
        target = tmp_path / "ranges"
        attempts = 0

        def unsupported_link(src: Path, dst: Path) -> None:
            nonlocal attempts
            attempts += 1
            raise OSError(errno.ENOTSUP, "Hard links unsupported", dst)

        monkeypatch.setattr(os, "link", unsupported_link)
        httpx_mock.add_response(text="B" * 35 + ":2\n")
        asyncio.run(download_offline_db(target, directory=True, end_prefix=1))
        assert attempts == 1
        assert (target / "00000.txt").read_text() == "B" * 35 + ":2\n"
        assert list(target.glob("*.tmp")) == []

    def test_new_shard_publication_uses_windows_exclusive_rename(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = tmp_path / "pending"
        destination = tmp_path / "00000.txt"
        source.write_text("B" * 35 + ":2\n")
        monkeypatch.setattr(
            offline_download_module, "os", SimpleNamespace(name="nt", rename=os.rename)
        )
        offline_download_module._publish_new_shard(source, destination)
        assert destination.read_text() == "B" * 35 + ":2\n"
        assert not source.exists()

    def test_refresh_of_hardlinked_lowercase_aliases_avoids_per_file_directory_scans(
        self, tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path.resolve() / "ranges"
        target.mkdir()
        for filename in ("0000a.txt", "0000b.txt"):
            source = target / filename
            source.write_text("A" * 35 + ":7\n")
            try:
                os.link(source, tmp_path / filename)
            except OSError:
                pytest.skip("Hard links unavailable")
        if not (target / "0000A.txt").exists():
            pytest.skip("Case-insensitive filesystem required")
        scans = 0
        iterdir = Path.iterdir

        def count_scans(path: Path) -> Iterator[Path]:
            nonlocal scans
            if path == target:
                scans += 1
            return iterdir(path)

        monkeypatch.setattr(Path, "iterdir", count_scans)
        httpx_mock.add_response(text="B" * 35 + ":2\n", is_reusable=True)
        stats = asyncio.run(
            download_offline_db(target, directory=True, start_prefix=10, end_prefix=12)
        )
        assert stats.prefixes_downloaded == 2
        assert scans <= 1
        assert (tmp_path / "0000a.txt").read_text() == "A" * 35 + ":7\n"

    def test_refresh_rechecks_a_hardlinked_sibling_before_its_request(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        first = target / "00000.txt"
        second = target / "00001.txt"
        first.write_text("A" * 35 + ":7\n")
        try:
            os.link(first, second)
        except OSError:
            pytest.skip("Hard links unavailable")
        httpx_mock.add_response(text="B" * 35 + ":2\n")

        with pytest.raises(OSError, match="Offline range changed during refresh"):
            asyncio.run(download_offline_db(target, directory=True, concurrency=1, end_prefix=2))
        assert first.read_text() == "B" * 35 + ":2\n"
        assert second.read_text() == "A" * 35 + ":7\n"
        assert len(httpx_mock.get_requests()) == 1

    @pytest.mark.parametrize("existing", [False, True])
    def test_in_place_refresh_rejects_case_distinct_legacy_spelling(
        self,
        tmp_path: Path,
        httpx_mock: HTTPXMock,
        monkeypatch: pytest.MonkeyPatch,
        existing: bool,
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        alias = target / "0000a.txt"
        alias.write_text("A" * 35 + ":7\n")
        canonical = target / "0000A.txt"
        if canonical.exists():
            pytest.skip("Case-sensitive filesystem required")
        if existing:
            canonical.write_text("B" * 35 + ":2\n")
        scandir = os.scandir

        # Linux lists files in an arbitrary order. List the canonical name first, so that
        # the check always has to look past it.
        def canonical_first(path: Any) -> Any:
            if path != target.resolve():
                return scandir(path)
            with scandir(path) as entries:
                return contextlib.nullcontext(sorted(entries, key=lambda entry: entry.name))

        monkeypatch.setattr(os, "scandir", canonical_first)
        before = {p.name: p.read_bytes() for p in target.iterdir()}

        with pytest.raises(ValueError, match="single canonical filename, 0000A.txt"):
            asyncio.run(download_offline_db(target, directory=True, start_prefix=10, end_prefix=11))
        assert {p.name: p.read_bytes() for p in target.iterdir()} == before
        assert httpx_mock.get_requests() == []

    @pytest.mark.parametrize("ntlm", [True, False])
    def test_conversion_accepts_a_single_lowercase_range(
        self, tmp_path: Path, httpx_mock: HTTPXMock, ntlm: bool
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        old = "a" * (35 if ntlm else 27) + ":7\n"
        new = "B" * (27 if ntlm else 35) + ":2\n"
        (target / "0000a.txt").write_text("\n" + old)
        httpx_mock.add_response(text=new)
        asyncio.run(
            download_offline_db(
                target, directory=True, ntlm=ntlm, force=True, start_prefix=10, end_prefix=11
            )
        )
        assert (target / "0000A.txt").read_text() == new
        assert _load_index(target / DEFAULT_INDEX_FILENAME) == ({}, "ntlm" if ntlm else "sha1")

    def test_conversion_keeps_lowercase_file_edited_during_download(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        shard = target / "0000a.txt"
        shard.write_text("A" * 35 + ":7\n")
        httpx_mock.add_response(text="B" * 27 + ":2\n")

        def edit(completed: int, total: int) -> None:
            shard.write_text("notes\n")

        with pytest.raises(OSError, match="0000a.txt"):
            asyncio.run(
                download_offline_db(
                    target,
                    directory=True,
                    ntlm=True,
                    force=True,
                    start_prefix=10,
                    end_prefix=11,
                    on_progress=edit,
                )
            )
        backups = list(tmp_path.glob(".pwned-convert-*/previous/0000a.txt"))
        assert [p.read_text() for p in backups] == ["notes\n"]
        assert (target / "0000A.txt").read_text() == "B" * 27 + ":2\n"

    def test_conversion_preserves_directory_attributes(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir(mode=0o750)
        (target / "00000.txt").write_text("A" * 35 + ":7\n")
        original_mode = target.stat().st_mode
        if sys.platform == "darwin":
            subprocess.run(  # noqa: S603
                ["/usr/bin/xattr", "-w", "com.example.processing", "keep", target], check=True
            )
        elif sys.platform == "linux":
            os.setxattr(target, "user.processing", b"keep")
        else:
            pytest.skip("Requires macOS or Linux extended attributes")

        httpx_mock.add_response(text="B" * 27 + ":2\n")
        asyncio.run(
            download_offline_db(target, directory=True, ntlm=True, force=True, end_prefix=1)
        )
        assert target.stat().st_mode == original_mode
        if sys.platform == "darwin":
            tag = subprocess.run(  # noqa: S603
                ["/usr/bin/xattr", "-p", "com.example.processing", target],
                capture_output=True,
                check=True,
            )
            assert tag.stdout.strip() == b"keep"
        elif sys.platform == "linux":
            assert os.getxattr(target, "user.processing") == b"keep"

    @pytest.mark.parametrize("convert", [False, True])
    @pytest.mark.parametrize("name", ["x" * 240, "é" * 120], ids=["ascii", "multibyte"])
    def test_long_directory_name(
        self, tmp_path: Path, httpx_mock: HTTPXMock, convert: bool, name: str
    ) -> None:
        target = tmp_path / name
        if convert:
            target.mkdir()
            (target / "00000.txt").write_text("A" * 35 + ":7\n")
        httpx_mock.add_response(text="B" * 27 + ":2\n")
        asyncio.run(
            download_offline_db(target, directory=True, ntlm=True, force=True, end_prefix=1)
        )
        assert (target / "00000.txt").read_text() == "B" * 27 + ":2\n"
        assert _load_index(target / DEFAULT_INDEX_FILENAME) == ({}, "ntlm")
        assert list(tmp_path.iterdir()) == [target]

    @pytest.mark.skipif(os.name == "nt", reason="POSIX directory conversion")
    def test_conversion_on_filesystem_without_xattr_support(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        (target / "00000.txt").write_text("A" * 35 + ":7\n")
        httpx_mock.add_response(text="B" * 27 + ":2\n")
        with (
            patch.object(offline_download_module, "sys", platform="linux"),
            patch.object(os, "listxattr", create=True, side_effect=OSError(errno.ENOTSUP, "xattr")),
        ):
            asyncio.run(
                download_offline_db(target, directory=True, ntlm=True, force=True, end_prefix=1)
            )
        assert (target / "00000.txt").read_text() == "B" * 27 + ":2\n"

    @pytest.mark.skipif(os.name == "nt", reason="POSIX directory conversion")
    @pytest.mark.parametrize(
        ("platform", "fail_listing"), [("darwin", False), ("linux", False), ("linux", True)]
    )
    def test_conversion_aborts_if_directory_attributes_cannot_be_copied(
        self, tmp_path: Path, httpx_mock: HTTPXMock, platform: str, fail_listing: bool
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        shard = target / "00000.txt"
        shard.write_text("A" * 35 + ":7\n")
        httpx_mock.add_response(text="B" * 27 + ":2\n")
        with (
            patch.object(offline_download_module, "sys", platform=platform),
            patch("ctypes.CDLL") as native,
            patch("ctypes.get_errno", return_value=errno.EPERM),
            patch.object(
                os, "listxattr", create=True, return_value=["security.test", "user.tag"]
            ) as listxattr,
            patch.object(os, "getxattr", create=True, return_value=b"keep"),
            patch.object(os, "setxattr", create=True, side_effect=PermissionError),
            pytest.raises(PermissionError),
        ):
            native.return_value.copyfile.return_value = -1
            if fail_listing:
                listxattr.side_effect = PermissionError
            asyncio.run(
                download_offline_db(target, directory=True, ntlm=True, force=True, end_prefix=1)
            )
        assert shard.read_text() == "A" * 35 + ":7\n"
        assert list(tmp_path.iterdir()) == [target]

    @pytest.mark.parametrize("during_move", [False, True])
    def test_conversion_keeps_unexpected_range_in_parked_directory(
        self,
        tmp_path: Path,
        httpx_mock: HTTPXMock,
        monkeypatch: pytest.MonkeyPatch,
        during_move: bool,
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        (target / "00000.txt").write_text("A" * 35 + ":7\n")
        (target / "notes").write_text("keep")
        original = os.replace
        httpx_mock.add_response(text="B" * 27 + ":2\n")

        def replace(src: str | Path, dst: str | Path) -> None:
            original(src, dst)
            if Path(dst) == target and not during_move:
                parked = Path(src).parent / "previous"
            elif Path(src).name == "notes" and during_move:
                parked = Path(src).parent
            else:
                return
            (parked / "00001.txt").write_text("unrelated notes")
            os.utime(parked, (100, 100))

        monkeypatch.setattr(os, "replace", replace)
        with pytest.raises(OSError):
            asyncio.run(
                download_offline_db(target, directory=True, ntlm=True, force=True, end_prefix=1)
            )
        assert [p.read_text() for p in tmp_path.rglob("00001.txt")] == ["unrelated notes"]
        assert (target / "notes").read_text() == "keep"

    def test_conversion_requires_all_existing_ranges(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        (target / "00001.txt").write_text("A" * 35 + ":7\n")
        httpx_mock.add_response(text="B" * 27 + ":2\n", is_optional=True)
        with pytest.raises(ValueError, match="all existing"):
            asyncio.run(
                download_offline_db(target, directory=True, ntlm=True, force=True, end_prefix=1)
            )
        assert (target / "00001.txt").read_text() == "A" * 35 + ":7\n"

    def test_conversion_never_overwrites_an_unexpected_staged_file(self, tmp_path: Path) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        (target / "notes").write_text("original")
        with (
            pytest.raises(OSError),
            offline_download_module._stage_conversion(
                target, range(1), target / DEFAULT_INDEX_FILENAME, {}, "ntlm"
            ) as staged,
        ):
            staged.mkdir()
            (staged / "notes").write_text("arrived during download")
            (staged / "00000.txt").mkdir()
        assert (target / "notes").read_text() == "original"
        assert (staged / "notes").read_text() == "arrived during download"
        assert (staged / "00000.txt").is_dir()

    def test_conversion_failure_before_first_shard_removes_staging(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        (target / "00000.txt").write_text("A" * 35 + ":7\n")
        httpx_mock.add_response(status_code=503)
        with pytest.raises(HIBPError, match="503"):
            asyncio.run(
                download_offline_db(
                    target, directory=True, force=True, ntlm=True, end_prefix=1, max_retries=0
                )
            )
        assert list(tmp_path.iterdir()) == [target]
        assert (target / "00000.txt").read_text() == "A" * 35 + ":7\n"

    @pytest.mark.parametrize("existing", [True, False])
    def test_external_index_does_not_supply_the_directory_mode(
        self, tmp_path: Path, httpx_mock: HTTPXMock, existing: bool
    ) -> None:
        target = tmp_path / "ranges"
        index = tmp_path / "00000.txt"
        index.write_text('{"mode":"sha1","etags":{"00000":"stale"}}')
        if existing:
            target.mkdir()
            (target / "00000.txt").write_text("B" * 27 + ":1\n")
        httpx_mock.add_response(text="B" * 27 + ":2\n")
        asyncio.run(
            download_offline_db(
                target, directory=True, ntlm=True, end_prefix=1, etag_cache_path=index
            )
        )
        assert "If-None-Match" not in httpx_mock.get_requests()[0].headers
        assert _load_index(index) == ({}, "ntlm")
        with OfflinePasswordsClient(target, ntlm=True) as reader:
            assert reader.check_hash("00000" + "B" * 27) == 2

    @pytest.mark.parametrize("custom", [False, True])
    def test_stale_default_index_cannot_allow_an_in_place_mode_change(
        self, tmp_path: Path, httpx_mock: HTTPXMock, custom: bool
    ) -> None:
        # An older forced conversion using --etag-cache could leave the default index behind.
        target = tmp_path / "ranges"
        target.mkdir()
        index = tmp_path / "external.json"
        (target / DEFAULT_INDEX_FILENAME).write_text('{"mode":"sha1","etags":{}}')
        index.write_text('{"mode":"ntlm","etags":{}}')
        for prefix in ("00000", "00001"):
            (target / f"{prefix}.txt").write_text("B" * 27 + ":2\n")
        before = {path: path.read_bytes() for path in [index, *target.iterdir()]}
        httpx_mock.add_response(text="A" * 35 + ":7\n", is_optional=True)
        httpx_mock.add_response(status_code=503, is_optional=True)
        with pytest.raises(ValueError, match="NTLM hashes.*requested SHA1"):
            asyncio.run(
                download_offline_db(
                    target,
                    directory=True,
                    etag_cache_path=index if custom else None,
                    end_prefix=2,
                    concurrency=1,
                    max_retries=0,
                )
            )
        assert httpx_mock.get_requests() == []
        assert {path: path.read_bytes() for path in [index, *target.iterdir()]} == before

    def test_valid_external_refresh_repairs_stale_default_index(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        default = target / DEFAULT_INDEX_FILENAME
        default.write_text('{"mode":"sha1","etags":{"00000":"stale"}}')
        index = tmp_path / "external.json"
        index.write_text('{"mode":"ntlm","etags":{"00000":"valid"}}')
        (target / "00000.txt").write_text("B" * 27 + ":2\n")
        httpx_mock.add_response(
            status_code=304, match_headers={"If-None-Match": "valid"}, is_optional=True
        )

        stats = asyncio.run(
            download_offline_db(
                target, directory=True, ntlm=True, etag_cache_path=index, end_prefix=1
            )
        )
        assert stats.prefixes_cached == 1
        assert len(httpx_mock.get_requests()) == 1
        assert _load_index(default) == ({}, "ntlm")
        assert _load_index(index) == ({"00000": "valid"}, "ntlm")
        with OfflinePasswordsClient(target, ntlm=True) as reader:
            assert reader.check_hash("00000" + "B" * 27) == 2

    @pytest.mark.parametrize("force", [False, True])
    def test_interrupted_legacy_conversion_keeps_both_indexes_and_ranges(
        self, tmp_path: Path, httpx_mock: HTTPXMock, force: bool
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        (target / DEFAULT_INDEX_FILENAME).write_text('{"mode":"sha1","etags":{}}')
        index = tmp_path / "external.json"
        index.write_text('{"mode":"ntlm","etags":{}}')
        for prefix in ("00000", "00001"):
            (target / f"{prefix}.txt").write_text("B" * 27 + ":2\n")
        before = {path: path.read_bytes() for path in [index, *target.iterdir()]}
        httpx_mock.add_response(text="A" * 35 + ":7\n")
        httpx_mock.add_response(status_code=503)
        with pytest.raises(HIBPError, match="503"):
            asyncio.run(
                download_offline_db(
                    target,
                    directory=True,
                    etag_cache_path=index,
                    force=force,
                    resume=force,
                    end_prefix=2,
                    concurrency=1,
                    max_retries=0,
                )
            )
        assert {path: path.read_bytes() for path in [index, *target.iterdir()]} == before

    @pytest.mark.parametrize("failure", ["staged-index", "directory", "external-index"])
    def test_mode_change_rolls_back_if_publication_fails(
        self, tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch, failure: str
    ) -> None:
        target = tmp_path / "ranges"
        httpx_mock.add_response(text="A" * 35 + ":7\n", is_reusable=True)
        asyncio.run(download_offline_db(target, directory=True, end_prefix=4))
        (target / "00001.txt").unlink()  # A new shard must be removed on rollback.
        (target / "keep").write_text("unrelated")
        external = tmp_path / "etags.json" if failure == "external-index" else None
        before = {p.name: p.read_bytes() for p in target.iterdir()}
        httpx_mock.add_response(text="B" * 27 + ":1\n", is_reusable=True)
        original = os.replace
        failed = False

        def replace(src: str | Path, dst: str | Path) -> None:
            nonlocal failed
            # The staged index, directory swap and external cache write are
            # the failure points before, during and after publication.
            if not failed and (
                (failure == "staged-index" and Path(dst).name == DEFAULT_INDEX_FILENAME)
                or (failure == "directory" and Path(dst) == target)
                or Path(dst) == external
            ):
                failed = True
                raise OSError("publication failed")
            original(src, dst)

        monkeypatch.setattr(os, "replace", replace)
        with pytest.raises(OSError, match="publication failed") as caught:
            asyncio.run(
                download_offline_db(
                    target,
                    directory=True,
                    ntlm=True,
                    force=True,
                    concurrency=1,
                    end_prefix=4,
                    etag_cache_path=external,
                )
            )
        assert {p.name: p.read_bytes() for p in target.iterdir()} == before
        if failure == "external-index":
            (staging,) = tmp_path.glob(".pwned-convert-*")
            assert (staging / "new").is_dir()
            assert str(staging / "new") in str(caught.value)
        else:
            assert list(tmp_path.iterdir()) == [target]

    @pytest.mark.parametrize("filename", ["00000.txt", "0000a.txt"], ids=["edit", "create"])
    def test_external_index_failure_preserves_late_range_changes(
        self,
        tmp_path: Path,
        httpx_mock: HTTPXMock,
        monkeypatch: pytest.MonkeyPatch,
        filename: str,
    ) -> None:
        target = tmp_path / "ranges"
        httpx_mock.add_response(text="A" * 35 + ":7\n", is_reusable=True)
        asyncio.run(download_offline_db(target, directory=True, end_prefix=2))
        before = {path.name: path.read_bytes() for path in target.iterdir()}
        external = tmp_path / "etags.json"
        httpx_mock.add_response(text="B" * 27 + ":1\n", is_reusable=True)
        replace = os.replace

        def fail_index_after_late_write(source: str | Path, destination: str | Path) -> None:
            if Path(destination) == external:
                (target / filename).write_bytes(b"concurrent change")
                raise OSError("external index publication failed")
            replace(source, destination)

        monkeypatch.setattr(os, "replace", fail_index_after_late_write)
        with pytest.raises(OSError, match="external index publication failed") as caught:
            asyncio.run(
                download_offline_db(
                    target,
                    directory=True,
                    ntlm=True,
                    force=True,
                    end_prefix=2,
                    etag_cache_path=external,
                )
            )

        assert {path.name: path.read_bytes() for path in target.iterdir()} == before
        (staging,) = tmp_path.glob(".pwned-convert-*")
        exposed = staging / "new"
        assert (exposed / filename).read_bytes() == b"concurrent change"
        assert str(exposed) in str(caught.value)
        assert isinstance(caught.value.__cause__, OSError)
        assert "external index publication failed" in str(caught.value.__cause__)

    @pytest.mark.skipif(os.name == "nt", reason="Needs a POSIX directory descriptor")
    def test_rollback_preserves_a_concurrent_file_in_the_old_directory(
        self, tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path.resolve() / "ranges"
        target.mkdir()
        old_shard = "A" * 35 + ":7\n"
        (target / "00000.txt").write_text(old_shard)
        (target / "notes").write_text("original")
        index = target.parent / "external.json"
        index.write_text('{"mode":"sha1","etags":{}}')
        httpx_mock.add_response(text="B" * 27 + ":2\n")
        replace = os.replace
        directory_fd = os.open(target, os.O_RDONLY)

        def fail_index(src: str | Path, dst: str | Path) -> None:
            if Path(dst) == index:
                # An editor's cwd can still point at the parked directory.
                fd = os.open("notes", os.O_CREAT | os.O_WRONLY | os.O_EXCL, dir_fd=directory_fd)
                with os.fdopen(fd, "w") as handle:
                    handle.write("concurrent edit")
                raise OSError("cannot publish external index")
            replace(src, dst)

        try:
            monkeypatch.setattr(os, "replace", fail_index)
            with pytest.raises(OSError) as exc:
                asyncio.run(
                    download_offline_db(
                        target,
                        directory=True,
                        ntlm=True,
                        force=True,
                        end_prefix=1,
                        etag_cache_path=index,
                    )
                )
        finally:
            os.close(directory_fd)

        assert {p.read_text() for p in tmp_path.rglob("notes")} == {"original", "concurrent edit"}
        (recovery,) = tmp_path.glob(".pwned-convert-*")
        assert str(recovery) in str(exc.value)
        assert (recovery / "previous" / "00000.txt").read_text() == old_shard
        assert _load_index(index) == ({}, "sha1")

    @pytest.mark.parametrize("kind", ["directory", "dangling-symlink"])
    def test_rollback_rename_does_not_replace_existing_entries(
        self, tmp_path: Path, kind: str
    ) -> None:
        source = tmp_path / "source"
        destination = tmp_path / "destination"
        if kind == "directory":
            source.mkdir()
            (source / "notes").write_text("original")
            destination.mkdir()
        else:
            try:
                source.symlink_to("missing-source")
                destination.symlink_to("missing-destination")
            except OSError:
                pytest.skip("Symbolic links unavailable")
        original = destination.lstat()

        with pytest.raises(FileExistsError):
            offline_download_module._rename_without_replacement(source, destination)

        assert os.path.samestat(original, destination.lstat())
        if kind == "directory":
            assert (source / "notes").read_text() == "original"
        else:
            assert source.readlink() == Path("missing-source")
            assert destination.readlink() == Path("missing-destination")

    def test_windows_rollback_uses_exclusive_rename(self, tmp_path: Path) -> None:
        source, destination = tmp_path / "source", tmp_path / "destination"
        with (
            patch("pwned._publication.sys", platform="win32"),
            patch.object(os, "rename") as rename,
        ):
            offline_download_module._rename_without_replacement(source, destination)
        rename.assert_called_once_with(source, destination)

    def test_linux_rollback_rename_uses_exclusive_native_flag(self, tmp_path: Path) -> None:
        source, destination = tmp_path / "source", tmp_path / "destination"
        with (
            patch("pwned._publication.sys", platform="linux"),
            patch("ctypes.CDLL") as native,
        ):
            rename = native.return_value.renameat2
            rename.return_value = 0
            offline_download_module._rename_without_replacement(source, destination)
        rename.assert_called_once_with(-100, os.fsencode(source), -100, os.fsencode(destination), 1)

    def test_macos_rollback_rename_uses_exclusive_native_flag(self, tmp_path: Path) -> None:
        source, destination = tmp_path / "source", tmp_path / "destination"
        with (
            patch("pwned._publication.sys", platform="darwin"),
            patch("ctypes.CDLL") as native,
        ):
            rename = native.return_value.renamex_np
            rename.return_value = 0
            offline_download_module._rename_without_replacement(source, destination)
        rename.assert_called_once_with(os.fsencode(source), os.fsencode(destination), 4)

    @pytest.mark.parametrize("native_errno", [None, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS])
    @pytest.mark.parametrize("occupied", [False, True])
    def test_unsupported_exclusive_rename_falls_back_without_replacing(
        self, tmp_path: Path, native_errno: int | None, occupied: bool
    ) -> None:
        # None: no renameat2 symbol (musl, FreeBSD). Otherwise the filesystem rejects the flag.
        source = tmp_path / "source"
        destination = tmp_path / "destination"
        source.write_text("source")
        if occupied:
            destination.write_text("existing")
        native = SimpleNamespace()
        if native_errno is not None:
            native = SimpleNamespace(renameat2=Mock(return_value=-1))

        with (
            patch("pwned._publication.sys", platform="linux"),
            patch("ctypes.CDLL", return_value=native),
            patch("ctypes.get_errno", return_value=native_errno),
        ):
            if occupied:
                with pytest.raises(FileExistsError) as caught:
                    offline_download_module._rename_without_replacement(source, destination)
                assert caught.value.filename == destination
            else:
                offline_download_module._rename_without_replacement(source, destination)

        if occupied:
            assert source.read_text() == "source"
            assert destination.read_text() == "existing"
        else:
            assert not source.exists()
            assert destination.read_text() == "source"

    def test_other_native_rename_errors_still_raise(self, tmp_path: Path) -> None:
        source, destination = tmp_path / "source", tmp_path / "destination"
        source.write_text("source")
        native = SimpleNamespace(renameat2=Mock(return_value=-1))
        with (
            patch("pwned._publication.sys", platform="linux"),
            patch("ctypes.CDLL", return_value=native),
            patch("ctypes.get_errno", return_value=errno.EACCES),
            pytest.raises(PermissionError),
        ):
            offline_download_module._rename_without_replacement(source, destination)
        assert source.read_text() == "source"

    def test_resume_empty_shard_is_mode_neutral(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        bucket = tmp_path / ".dump.part" / "00"
        bucket.mkdir(parents=True)
        (bucket / "00000.txt").write_text("")
        httpx_mock.add_response(text="B" * 27 + ":1\n", is_reusable=True)
        target = tmp_path / "dump"
        asyncio.run(download_offline_db(target, ntlm=True, end_prefix=2))
        assert target.read_text().split() == [f"0000{i}{'B' * 27}:1" for i in range(2)]

    def test_single_file_resume_rejects_mismatched_mode(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        target = tmp_path / "dump"
        httpx_mock.add_response(text="A" * 35 + ":7\n")
        httpx_mock.add_response(status_code=503)
        with pytest.raises(HIBPError):
            asyncio.run(download_offline_db(target, end_prefix=2, concurrency=1, max_retries=0))
        httpx_mock.add_response(text="B" * 27 + ":1\n", is_optional=True)
        with pytest.raises(ValueError, match="mode"):
            asyncio.run(download_offline_db(target, ntlm=True, end_prefix=2))
        assert not target.exists()

    def test_resume_without_etag_skips_existing_shards(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output = tmp_path / "sha1.txt"
        work_dir = output.parent / f".{output.name}.part"
        existing_shard = work_dir / "00" / "00000.txt"
        existing_shard.parent.mkdir(parents=True, exist_ok=True)
        existing_shard.write_text(f"{'1' * 35}:7\n", encoding="utf-8")

        # Only 00001 should be requested over HTTP.
        httpx_mock.add_response(url=f"{BASE_URL}/range/00001", text=f"{'2' * 35}:8\n")

        progress: list[tuple[int, int]] = []

        async def run() -> DownloadStats:
            return await download_offline_db(
                output,
                start_prefix=0,
                end_prefix=2,
                resume=True,
                on_progress=lambda done, total: progress.append((done, total)),
            )

        stats = asyncio.run(run())

        assert sorted(progress) == [(1, 2), (2, 2)]

        assert stats.prefixes_total == 2
        assert stats.prefixes_cached == 1
        assert stats.prefixes_downloaded == 1
        assert stats.hashes_written == 2
        assert len(httpx_mock.get_requests()) == 1
        assert not work_dir.exists()

        with OfflinePasswordsClient(output) as client:
            assert client.check_hash(f"00000{'1' * 35}") == 7
            assert client.check_hash(f"00001{'2' * 35}") == 8

    def test_resume_false_cleans_existing_work_dir(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output = tmp_path / "sha1.txt"
        work_dir = output.parent / f".{output.name}.part"
        stale_shard = work_dir / "00" / "00000.txt"
        stale_shard.parent.mkdir(parents=True, exist_ok=True)
        stale_shard.write_text(f"{'9' * 35}:999\n", encoding="utf-8")

        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", text=f"{'1' * 35}:10\n")

        async def run() -> DownloadStats:
            return await download_offline_db(output, start_prefix=0, end_prefix=1, resume=False)

        stats = asyncio.run(run())
        assert stats.prefixes_cached == 0
        assert stats.prefixes_downloaded == 1
        assert stats.hashes_written == 1
        assert not work_dir.exists()

        with OfflinePasswordsClient(output) as client:
            assert client.check_hash(f"00000{'9' * 35}") == 0
            assert client.check_hash(f"00000{'1' * 35}") == 10

    def test_etag_revalidation_304_200_and_missing_etag(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output = tmp_path / "sha1.txt"
        etag_cache = tmp_path / "cache" / "etags.json"

        # Initial download:
        # 00000 -> ETag "e0"
        # 00001 -> ETag "e1"
        # 00002 -> No ETag header
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'A' * 35}:1\n",
            headers={"ETag": '"e0"'},
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00001",
            text=f"{'B' * 35}:2\n",
            headers={"ETag": '"e1"'},
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00002",
            text=f"{'C' * 35}:3\n",
        )

        async def run_once() -> DownloadStats:
            return await download_offline_db(
                output,
                start_prefix=0,
                end_prefix=3,
                etag_cache_path=etag_cache,
            )

        stats1 = asyncio.run(run_once())
        assert stats1.prefixes_downloaded == 3
        assert stats1.prefixes_cached == 0

        # work_dir is preserved when etag_cache_path is set.
        work_dir = output.parent / f".{output.name}.part"
        assert work_dir.exists()
        assert json.loads(etag_cache.read_text(encoding="utf-8")) == {
            "00000": '"e0"',
            "00001": '"e1"',
        }

        # Second run with resume=True:
        # 00000 -> 304 Not Modified (cached)
        # 00001 -> 200 OK with updated body & new ETag "e1-new"
        # 00002 -> had no stored ETag, fetches fresh without If-None-Match and gets ETag "e2"
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=304)
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00001",
            text=f"{'B' * 35}:22\n",
            headers={"ETag": '"e1-new"'},
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00002",
            text=f"{'C' * 35}:33\n",
            headers={"ETag": '"e2"'},
        )

        stats2 = asyncio.run(run_once())
        assert stats2.prefixes_total == 3
        assert stats2.prefixes_cached == 1
        assert stats2.prefixes_downloaded == 2
        assert stats2.hashes_written == 3

        reqs = httpx_mock.get_requests()[3:]
        by_path = {req.url.path: req for req in reqs}
        assert by_path["/range/00000"].headers["If-None-Match"] == '"e0"'
        assert by_path["/range/00001"].headers["If-None-Match"] == '"e1"'
        assert "If-None-Match" not in by_path["/range/00002"].headers

        assert json.loads(etag_cache.read_text(encoding="utf-8")) == {
            "00000": '"e0"',
            "00001": '"e1-new"',
            "00002": '"e2"',
        }

        with OfflinePasswordsClient(output) as client:
            assert client.check_hash(f"00000{'A' * 35}") == 1
            assert client.check_hash(f"00001{'B' * 35}") == 22
            assert client.check_hash(f"00002{'C' * 35}") == 33

    @pytest.mark.parametrize(
        "corrupt_content",
        [
            "{not valid json",
            '["a", "list"]',
        ],
    )
    def test_corrupt_etag_cache_falls_back_gracefully(
        self, tmp_path: Path, httpx_mock: HTTPXMock, corrupt_content: str
    ) -> None:
        output = tmp_path / "sha1.txt"
        etag_cache = tmp_path / "etags.json"
        etag_cache.write_text(corrupt_content, encoding="utf-8")

        work_dir = output.parent / f".{output.name}.part"
        shard = work_dir / "00" / "00000.txt"
        shard.parent.mkdir(parents=True, exist_ok=True)
        shard.write_text(f"{'A' * 35}:1\n", encoding="utf-8")

        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'A' * 35}:5\n",
            headers={"ETag": '"fresh"'},
        )

        async def run() -> DownloadStats:
            return await download_offline_db(
                output,
                start_prefix=0,
                end_prefix=1,
                etag_cache_path=etag_cache,
            )

        stats = asyncio.run(run())
        assert stats.prefixes_downloaded == 1
        assert json.loads(etag_cache.read_text(encoding="utf-8")) == {"00000": '"fresh"'}

    def test_load_etags_filters_non_strings_and_handles_oserror(self, tmp_path: Path) -> None:
        mixed_file = tmp_path / "mixed.json"
        mixed_file.write_text('{"00000": "etag0", "00001": 123}', encoding="utf-8")
        assert _load_etags(mixed_file) == {"00000": "etag0"}
        assert _load_index(mixed_file) == ({"00000": "etag0"}, None)

        structured = tmp_path / "structured.json"
        structured.write_text(
            json.dumps({"mode": "ntlm", "etags": {"00000": '"e0"', "00001": 99}}),
            encoding="utf-8",
        )
        assert _load_index(structured) == ({"00000": '"e0"'}, "ntlm")
        assert _load_etags(structured) == {"00000": '"e0"'}

        bad_mode = tmp_path / "bad_mode.json"
        bad_mode.write_text(
            json.dumps({"mode": "md5", "etags": {"00000": '"e0"'}}),
            encoding="utf-8",
        )
        assert _load_index(bad_mode) == ({"00000": '"e0"'}, None)

        # Directory path triggers OSError on read_text.
        assert _load_etags(tmp_path) == {}
        assert _load_index(tmp_path) == ({}, None)

    def test_single_file_force_ignores_cached_shards_without_etag_cache(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output = tmp_path / "sha1.txt"
        work_dir = output.parent / f".{output.name}.part"
        stale_shard = work_dir / "00" / "00000.txt"
        stale_shard.parent.mkdir(parents=True, exist_ok=True)
        stale_shard.write_text(f"{'9' * 35}:999\n", encoding="utf-8")

        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", text=f"{'1' * 35}:10\n")

        async def run() -> DownloadStats:
            return await download_offline_db(
                output,
                start_prefix=0,
                end_prefix=1,
                resume=True,
                force=True,
            )

        stats = asyncio.run(run())
        assert stats.prefixes_cached == 0
        assert stats.prefixes_downloaded == 1
        assert stats.hashes_written == 1
        assert not work_dir.exists()

        with OfflinePasswordsClient(output) as client:
            assert client.check_hash(f"00000{'9' * 35}") == 0
            assert client.check_hash(f"00000{'1' * 35}") == 10

    def test_single_file_force_ignores_saved_etags_and_rebuilds_cache(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output = tmp_path / "sha1.txt"
        etag_cache = tmp_path / "etags.json"
        etag_cache.write_text(json.dumps({"00000": '"old-etag"'}), encoding="utf-8")

        work_dir = output.parent / f".{output.name}.part"
        stale_shard = work_dir / "00" / "00000.txt"
        stale_shard.parent.mkdir(parents=True, exist_ok=True)
        stale_shard.write_text(f"{'A' * 35}:1\n", encoding="utf-8")

        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'A' * 35}:55\n",
            headers={"ETag": '"new-etag"'},
        )

        async def run() -> DownloadStats:
            return await download_offline_db(
                output,
                start_prefix=0,
                end_prefix=1,
                resume=True,
                force=True,
                etag_cache_path=etag_cache,
            )

        stats = asyncio.run(run())
        assert stats.prefixes_cached == 0
        assert stats.prefixes_downloaded == 1
        assert stats.hashes_written == 1

        reqs = httpx_mock.get_requests()
        assert len(reqs) == 1
        assert "If-None-Match" not in reqs[0].headers
        assert json.loads(etag_cache.read_text(encoding="utf-8")) == {"00000": '"new-etag"'}
        with OfflinePasswordsClient(output) as client:
            assert client.check_hash(f"00000{'A' * 35}") == 55


class TestDirectoryMode:
    def test_directory_download_writes_flat_shards_and_index(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'A' * 35}:10\r\n{'0' * 35}:0\r\n",
            headers={"ETag": '"e0"'},
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00001",
            text=f"{'B' * 35}:20\n{'C' * 35}:30\n",
            headers={"ETag": '"e1"'},
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00002",
            text=f"{'D' * 35}:40\n",
        )

        output_dir = tmp_path / "hibp_shards"

        async def run() -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=3,
                directory=True,
            )

        stats = asyncio.run(run())

        assert stats.directory is True
        assert stats.prefixes_total == 3
        assert stats.prefixes_downloaded == 3
        assert stats.prefixes_cached == 0
        assert stats.hashes_written == 4
        assert stats.ranges_per_second >= 0.0
        assert stats.output_path == str(output_dir)

        assert (output_dir / "00000.txt").read_bytes() == (
            f"{'A' * 35}:10\r\n{'0' * 35}:0\r\n".encode("ascii")
        )
        assert (output_dir / "00001.txt").read_text(encoding="utf-8") == (
            f"{'B' * 35}:20\n{'C' * 35}:30\n"
        )
        assert (output_dir / "00002.txt").read_text(encoding="utf-8") == f"{'D' * 35}:40\n"

        index_path = output_dir / DEFAULT_INDEX_FILENAME
        raw_index = index_path.read_text(encoding="utf-8")
        assert raw_index.startswith('{"mode":"sha1","etags":{')
        assert "\n" not in raw_index
        assert json.loads(raw_index) == {
            "mode": "sha1",
            "etags": {
                "00000": '"e0"',
                "00001": '"e1"',
            },
        }
        # No .part work directory created in directory mode.
        assert not (tmp_path / f".{output_dir.name}.part").exists()

    @pytest.mark.parametrize("index_dir", ["meta", "shards"])
    def test_directory_mode_custom_etag_cache_path(
        self, tmp_path: Path, httpx_mock: HTTPXMock, index_dir: str
    ) -> None:
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'A' * 35}:1\n",
            headers={"ETag": '"custom-e0"'},
        )
        output_dir = tmp_path / "shards"
        custom_index = tmp_path / index_dir / "index.json"

        async def run() -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=1,
                directory=True,
                etag_cache_path=custom_index,
            )

        stats = asyncio.run(run())
        assert stats.directory is True
        assert stats.hashes_written == 1
        assert json.loads(custom_index.read_text(encoding="utf-8")) == {
            "mode": "sha1",
            "etags": {"00000": '"custom-e0"'},
        }
        assert not (output_dir / DEFAULT_INDEX_FILENAME).exists()

    def test_directory_incremental_refresh_handles_304_200_and_missing_etag(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output_dir = tmp_path / "hibp_dir"

        # Initial download:
        # 00000 -> ETag "e0"
        # 00001 -> ETag "e1"
        # 00002 -> No ETag header
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'A' * 35}:1\n{'E' * 35}:4\n",
            headers={"ETag": '"e0"'},
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00001",
            text=f"{'B' * 35}:2\n",
            headers={"ETag": '"e1"'},
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00002",
            text=f"{'C' * 35}:3\n",
        )

        async def run_download(*, overwrite: bool = True) -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=3,
                directory=True,
                overwrite=overwrite,
            )

        stats1 = asyncio.run(run_download(overwrite=False))
        assert stats1.directory is True
        assert stats1.prefixes_downloaded == 3
        assert stats1.prefixes_cached == 0
        assert stats1.hashes_written == 4

        # Second run on existing indexed directory (even with overwrite=False):
        # 00000 -> 304 Not Modified (cached, original file untouched and not re-read)
        # 00001 -> 200 OK with updated content and ETag "e1-new" (2 hashes written)
        # 00002 -> no ETag in index -> fetched fresh without If-None-Match, gets "e2" (1 hash)
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=304)
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00001",
            text=f"{'B' * 35}:22\n{'F' * 35}:99\n",
            headers={"ETag": '"e1-new"'},
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00002",
            text=f"{'C' * 35}:33\n",
            headers={"ETag": '"e2"'},
        )

        stats2 = asyncio.run(run_download(overwrite=False))
        assert stats2.directory is True
        assert stats2.prefixes_total == 3
        assert stats2.prefixes_cached == 1
        assert stats2.prefixes_downloaded == 2
        assert stats2.hashes_written == 3

        reqs = httpx_mock.get_requests()[3:]
        by_path = {req.url.path: req for req in reqs}
        assert by_path["/range/00000"].headers["If-None-Match"] == '"e0"'
        assert by_path["/range/00001"].headers["If-None-Match"] == '"e1"'
        assert "If-None-Match" not in by_path["/range/00002"].headers

        index_path = output_dir / DEFAULT_INDEX_FILENAME
        assert json.loads(index_path.read_text(encoding="utf-8")) == {
            "mode": "sha1",
            "etags": {
                "00000": '"e0"',
                "00001": '"e1-new"',
                "00002": '"e2"',
            },
        }
        assert (output_dir / "00000.txt").read_text(encoding="utf-8") == (
            f"{'A' * 35}:1\n{'E' * 35}:4\n"
        )
        assert (output_dir / "00001.txt").read_text(encoding="utf-8") == (
            f"{'B' * 35}:22\n{'F' * 35}:99\n"
        )
        assert (output_dir / "00002.txt").read_text(encoding="utf-8") == f"{'C' * 35}:33\n"

    def test_directory_force_ignores_saved_etags_and_rebuilds_index(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output_dir = tmp_path / "hibp_dir"

        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'A' * 35}:1\n",
            headers={"ETag": '"e0"'},
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00001",
            text=f"{'B' * 35}:2\n",
            headers={"ETag": '"e1"'},
        )

        async def run_initial() -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=2,
                directory=True,
            )

        asyncio.run(run_initial())

        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'A' * 35}:100\n",
            headers={"ETag": '"e0-fresh"'},
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00001",
            text=f"{'B' * 35}:200\n",
        )

        async def run_force() -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=2,
                directory=True,
                force=True,
            )

        stats = asyncio.run(run_force())
        assert stats.directory is True
        assert stats.prefixes_cached == 0
        assert stats.prefixes_downloaded == 2
        assert stats.hashes_written == 2

        reqs = httpx_mock.get_requests()[2:]
        assert all("If-None-Match" not in req.headers for req in reqs)

        index_path = output_dir / DEFAULT_INDEX_FILENAME
        assert json.loads(index_path.read_text(encoding="utf-8")) == {
            "mode": "sha1",
            "etags": {"00000": '"e0-fresh"'},
        }
        assert (output_dir / "00000.txt").read_text(encoding="utf-8") == f"{'A' * 35}:100\n"
        assert (output_dir / "00001.txt").read_text(encoding="utf-8") == f"{'B' * 35}:200\n"

    def test_directory_resume_false_ignores_saved_etags(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output_dir = tmp_path / "hibp_dir"
        output_dir.mkdir()
        (output_dir / "00000.txt").write_text(f"{'A' * 35}:1\n", encoding="utf-8")
        index_path = output_dir / DEFAULT_INDEX_FILENAME
        index_path.write_text(json.dumps({"00000": '"old"'}), encoding="utf-8")

        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'A' * 35}:77\n",
            headers={"ETag": '"rebuilt"'},
        )

        async def run() -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=1,
                directory=True,
                resume=False,
            )

        stats = asyncio.run(run())
        assert stats.prefixes_cached == 0
        assert stats.prefixes_downloaded == 1
        reqs = httpx_mock.get_requests()
        assert len(reqs) == 1
        assert "If-None-Match" not in reqs[0].headers
        assert json.loads(index_path.read_text(encoding="utf-8")) == {
            "mode": "sha1",
            "etags": {"00000": '"rebuilt"'},
        }

    @pytest.mark.parametrize("overwrite", [False, True])
    def test_directory_safety_existing_file_raises_file_exists_error(
        self, tmp_path: Path, httpx_mock: HTTPXMock, overwrite: bool
    ) -> None:
        existing_file = tmp_path / "not_a_dir.txt"
        existing_file.write_text("keep me", encoding="utf-8")

        async def run() -> None:
            await download_offline_db(
                existing_file,
                start_prefix=0,
                end_prefix=1,
                directory=True,
                overwrite=overwrite,
            )

        with pytest.raises(FileExistsError, match="Output path is an existing file:"):
            asyncio.run(run())

        assert httpx_mock.get_requests() == []
        assert existing_file.read_text(encoding="utf-8") == "keep me"

    def test_directory_safety_non_empty_without_index_raises_when_overwrite_false(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output_dir = tmp_path / "non_empty"
        output_dir.mkdir()
        (output_dir / "stray.txt").write_text("stray", encoding="utf-8")

        async def run() -> None:
            await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=1,
                directory=True,
                overwrite=False,
            )

        with pytest.raises(
            FileExistsError,
            match=r"Output directory is not empty and has no saved index:.*--overwrite",
        ):
            asyncio.run(run())

        assert httpx_mock.get_requests() == []

    def test_directory_safety_non_empty_without_index_succeeds_when_overwrite_true(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output_dir = tmp_path / "non_empty"
        output_dir.mkdir()
        (output_dir / "stray.txt").write_text("stray", encoding="utf-8")

        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'A' * 35}:5\n",
            headers={"ETag": '"e0"'},
        )

        async def run() -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=1,
                directory=True,
                overwrite=True,
            )

        stats = asyncio.run(run())
        assert stats.directory is True
        assert stats.prefixes_downloaded == 1
        assert stats.hashes_written == 1
        assert (output_dir / "00000.txt").read_text(encoding="utf-8") == f"{'A' * 35}:5\n"
        index_path = output_dir / DEFAULT_INDEX_FILENAME
        assert json.loads(index_path.read_text(encoding="utf-8")) == {
            "mode": "sha1",
            "etags": {"00000": '"e0"'},
        }

    def test_directory_interrupted_initial_download_preserves_index_and_resumes_without_overwrite(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output_dir = tmp_path / "resumable_dir"

        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'A' * 35}:5\r\n",
            headers={"ETag": '"e0"'},
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00001",
            status_code=500,
        )

        async def run_first() -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=2,
                directory=True,
                concurrency=1,
                overwrite=False,
                max_retries=0,
            )

        with pytest.raises(HIBPError, match="HTTP 500 for prefix 00001"):
            asyncio.run(run_first())

        index_path = output_dir / DEFAULT_INDEX_FILENAME
        assert index_path.exists()
        assert json.loads(index_path.read_text(encoding="utf-8")) == {
            "mode": "sha1",
            "etags": {"00000": '"e0"'},
        }

        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            status_code=304,
        )
        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00001",
            text=f"{'B' * 35}:9\r\n",
            headers={"ETag": '"e1"'},
        )

        async def run_resume() -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=2,
                directory=True,
                concurrency=1,
                overwrite=False,
                max_retries=0,
            )

        stats = asyncio.run(run_resume())
        assert stats.prefixes_cached == 1
        assert stats.prefixes_downloaded == 1
        assert stats.hashes_written == 1
        reqs = httpx_mock.get_requests()
        assert reqs[2].headers["If-None-Match"] == '"e0"'
        assert json.loads(index_path.read_text(encoding="utf-8")) == {
            "mode": "sha1",
            "etags": {
                "00000": '"e0"',
                "00001": '"e1"',
            },
        }

    def test_directory_304_refresh_never_loads_entire_cached_prefix_files(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output_dir = tmp_path / "cached_dir"
        output_dir.mkdir()
        shard0 = output_dir / "00000.txt"
        shard0.write_text(f"{'A' * 35}:5\n", encoding="utf-8")
        (output_dir / DEFAULT_INDEX_FILENAME).write_text(
            json.dumps({"mode": "sha1", "etags": {"00000": '"e0"'}}),
            encoding="utf-8",
        )
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=304)

        original_read_text = Path.read_text
        read_paths: list[Path] = []

        def tracking_read_text(self: Path, *args: object, **kwargs: object) -> str:
            read_paths.append(self)
            return original_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

        async def run() -> DownloadStats:
            with patch.object(Path, "read_text", tracking_read_text):
                return await download_offline_db(
                    output_dir,
                    start_prefix=0,
                    end_prefix=1,
                    directory=True,
                )

        stats = asyncio.run(run())
        assert stats.prefixes_cached == 1
        assert stats.prefixes_downloaded == 0
        assert stats.hashes_written == 0
        assert shard0 not in read_paths

    def test_directory_shard_write_is_atomic_on_error(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output_dir = tmp_path / "atomic_dir"
        output_dir.mkdir()
        shard0 = output_dir / "00000.txt"
        shard0.write_text(f"{'A' * 35}:1\n", encoding="utf-8")
        (output_dir / DEFAULT_INDEX_FILENAME).write_text(
            json.dumps({"mode": "sha1", "etags": {"00000": '"old"'}}),
            encoding="utf-8",
        )

        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'B' * 35}:99\n",
            headers={"ETag": '"new"'},
        )

        real_replace = os.replace

        def fail_shard_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
            if Path(dst) == shard0:
                raise OSError("disk full on shard")
            real_replace(src, dst)

        async def run() -> None:
            with patch.object(os, "replace", side_effect=fail_shard_replace):
                await download_offline_db(
                    output_dir,
                    start_prefix=0,
                    end_prefix=1,
                    directory=True,
                )

        with pytest.raises(OSError, match="disk full on shard"):
            asyncio.run(run())

        assert shard0.read_text(encoding="utf-8") == f"{'A' * 35}:1\n"
        assert list(output_dir.glob("*.tmp")) == []

    def test_directory_periodic_etag_checkpointing(
        self, tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(offline_download_module, "ETAG_CHECKPOINT_INTERVAL", 2)
        for i in range(4):
            httpx_mock.add_response(
                url=f"{BASE_URL}/range/{i:05X}",
                text=f"{'A' * 35}:{i + 1}\n",
                headers={"ETag": f'"e{i}"'},
            )

        output_dir = tmp_path / "checkpoint_dir"
        saved_snapshots: list[int] = []
        real_save_etags = offline_download_module._save_etags

        def spy_save_etags(path: Path, etags: dict[str, str], *, mode: str | None = None) -> None:
            saved_snapshots.append(len(etags))
            real_save_etags(path, etags, mode=mode)

        monkeypatch.setattr(offline_download_module, "_save_etags", spy_save_etags)

        async def run() -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=4,
                directory=True,
                concurrency=1,
            )

        stats = asyncio.run(run())
        assert stats.prefixes_downloaded == 4
        # Initial empty index (0), checkpoint at 2, checkpoint at 4, final flush at 4.
        assert saved_snapshots == [0, 2, 4, 4]

    def test_directory_mode_mismatch_raises_unless_forced_or_no_resume(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output_dir = tmp_path / "mode_dir"
        output_dir.mkdir()
        (output_dir / "00000.txt").write_text(f"{'A' * 35}:1\n", encoding="utf-8")
        index_path = output_dir / DEFAULT_INDEX_FILENAME
        index_path.write_text(
            json.dumps({"mode": "sha1", "etags": {"00000": '"e0"'}}),
            encoding="utf-8",
        )

        async def run_mismatch() -> None:
            await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=1,
                directory=True,
                ntlm=True,
            )

        with pytest.raises(ValueError, match="SHA1 hashes.*requested NTLM mode"):
            asyncio.run(run_mismatch())
        assert httpx_mock.get_requests() == []

        httpx_mock.add_response(
            url=httpx.URL(f"{BASE_URL}/range/00000", params={"mode": "ntlm"}),
            text=f"{'B' * 27}:7\n",
            headers={"ETag": '"ntlm-0"'},
        )

        async def run_force_rebuild() -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=1,
                directory=True,
                ntlm=True,
                force=True,
            )

        stats = asyncio.run(run_force_rebuild())
        assert stats.ntlm is True
        assert stats.prefixes_downloaded == 1
        assert json.loads(index_path.read_text(encoding="utf-8")) == {
            "mode": "ntlm",
            "etags": {"00000": '"ntlm-0"'},
        }

        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'C' * 35}:9\n",
            headers={"ETag": '"sha1-0"'},
        )

        async def run_no_resume_rebuild() -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=1,
                directory=True,
                ntlm=False,
                resume=False,
            )

        stats2 = asyncio.run(run_no_resume_rebuild())
        assert stats2.ntlm is False
        assert json.loads(index_path.read_text(encoding="utf-8")) == {
            "mode": "sha1",
            "etags": {"00000": '"sha1-0"'},
        }

    def test_directory_safety_empty_existing_directory_succeeds_when_overwrite_false(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        output_dir = tmp_path / "empty_dir"
        output_dir.mkdir()

        httpx_mock.add_response(
            url=f"{BASE_URL}/range/00000",
            text=f"{'A' * 35}:7\n",
            headers={"ETag": '"e0"'},
        )

        async def run() -> DownloadStats:
            return await download_offline_db(
                output_dir,
                start_prefix=0,
                end_prefix=1,
                directory=True,
                overwrite=False,
            )

        stats = asyncio.run(run())
        assert stats.directory is True
        assert stats.prefixes_downloaded == 1
        assert stats.hashes_written == 1
        assert (output_dir / "00000.txt").read_text(encoding="utf-8") == f"{'A' * 35}:7\n"


class TestRetriesErrorsAndConcurrency:
    @pytest.mark.skipif(os.name == "nt", reason="POSIX name guard")
    def test_unlocked_marker_does_not_block_or_lose_preexisting_files(self, tmp_path: Path) -> None:
        marker = tmp_path / ".ranges.pwned-download.lock"
        marker.mkdir()
        notes = marker / "notes"
        notes.write_text("keep")
        target = tmp_path / "ranges"
        with offline_download_module._directory_writer(target):
            assert target.is_dir()
        assert notes.read_text() == "keep"

    @pytest.mark.skipif(os.name == "nt", reason="POSIX directory locks follow the inode")
    def test_writer_rejects_a_directory_replaced_while_locking(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        original = os.open

        def replace_after_open(path: Path, flags: int) -> int:
            fd = original(path, flags)
            target.rename(tmp_path / "previous")
            target.mkdir()
            return fd

        with monkeypatch.context() as patcher:
            patcher.setattr(os, "open", replace_after_open)
            with (
                pytest.raises(OSError, match="directory changed"),
                offline_download_module._directory_writer(target),
            ):
                pytest.fail("writer acquired a lock on the previous directory")
        with offline_download_module._directory_writer(target):
            assert list(target.iterdir()) == []

    @pytest.mark.parametrize("busy", [FileExistsError(), PermissionError()])
    def test_windows_download_lock_releases_after_failure(
        self, tmp_path: Path, busy: OSError
    ) -> None:
        target = tmp_path / "ranges"
        marker = target.resolve().parent / ".ranges.pwned-download.lock"
        marker.touch()
        with (
            patch.object(offline_download_module, "sys", platform="win32"),
            patch.object(offline_download_module, "os") as windows,
        ):
            windows.O_CREAT, windows.O_EXCL, windows.O_TEMPORARY = 1, 2, 4
            windows.open.side_effect = [123, busy]
            with (
                pytest.raises(RuntimeError, match="aborted"),
                offline_download_module._directory_writer(target),
            ):
                windows.open.assert_called_once_with(marker, 1 | 2 | 4)
                with (
                    pytest.raises(OSError, match="download"),
                    offline_download_module._directory_writer(target),
                ):
                    pytest.fail("acquired a second writer")
                windows.close.assert_not_called()
                raise RuntimeError("aborted")
            windows.close.assert_called_once_with(123)

    def test_windows_lock_preserves_parent_permission_errors(self, tmp_path: Path) -> None:
        with (
            patch.object(offline_download_module, "sys", platform="win32"),
            patch.object(offline_download_module, "os") as windows,
        ):
            windows.open.side_effect = PermissionError("cannot create files")
            with (
                pytest.raises(PermissionError, match="cannot create files"),
                offline_download_module._directory_writer(tmp_path / "ranges"),
            ):
                pytest.fail("write permission required")

    def test_windows_conversion_uses_stable_sibling_marker(self, tmp_path: Path) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        (target / "00000.txt").write_text("A" * 35 + ":7\n")
        with (
            patch.object(offline_download_module, "sys", platform="win32"),
            offline_download_module._stage_conversion(
                target, range(1), target / DEFAULT_INDEX_FILENAME, {}, "ntlm"
            ) as staged,
        ):
            staged.mkdir()
            (staged / "00000.txt").write_text("B" * 27 + ":2\n")
        assert (target / "00000.txt").read_text() == "B" * 27 + ":2\n"
        assert _load_index(target / DEFAULT_INDEX_FILENAME) == ({}, "ntlm")

    @pytest.mark.parametrize("name", ["ranges", "x" * 240], ids=["short", "long"])
    def test_conversion_lock_protects_only_the_swapping_dump(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, httpx_mock: HTTPXMock, name: str
    ) -> None:
        target = tmp_path / name
        target.mkdir()
        (target / "00000.txt").write_text("A" * 35 + ":7\n")
        sibling = tmp_path / "sibling"
        original = os.replace
        observed = []

        def replace(src: str | Path, dst: str | Path) -> None:
            original(src, dst)
            if target in (Path(src), Path(dst)):
                observed.append(target.exists())
                # Create the sibling during the gap and reopen it after publication.
                with (
                    offline_download_module._directory_writer(sibling),
                    pytest.raises(OSError, match="download"),
                    offline_download_module._directory_writer(target),
                ):
                    pytest.fail("overlapping download during directory swap")

        monkeypatch.setattr(os, "replace", replace)
        httpx_mock.add_response(text="B" * 27 + ":2\n")
        asyncio.run(
            download_offline_db(target, directory=True, ntlm=True, force=True, end_prefix=1)
        )
        assert observed == [False, True]

    def test_sibling_conversions_can_publish_during_the_same_swap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        first, second = tmp_path / "first", tmp_path / "second"
        original = os.replace

        def convert(target: Path) -> None:
            target.mkdir()
            (target / "00000.txt").write_text("A" * 35 + ":7\n")
            with (
                offline_download_module._directory_writer(target),
                offline_download_module._stage_conversion(
                    target, range(1), target / DEFAULT_INDEX_FILENAME, {}, "ntlm"
                ) as staged,
            ):
                staged.mkdir()
                (staged / "00000.txt").write_text("B" * 27 + ":2\n")

        def replace(src: str | Path, dst: str | Path) -> None:
            original(src, dst)
            if Path(src) == first:
                convert(second)

        monkeypatch.setattr(os, "replace", replace)
        convert(first)
        for target in (first, second):
            assert (target / "00000.txt").read_text() == "B" * 27 + ":2\n"
            assert _load_index(target / DEFAULT_INDEX_FILENAME) == ({}, "ntlm")

    def test_directory_refresh_keeps_locked_path_after_chdir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        other = tmp_path / "other"
        other.mkdir()

        def respond(request: httpx.Request) -> httpx.Response:
            monkeypatch.chdir(other)
            return httpx.Response(200, text="B" * 35 + ":3\n", headers={"etag": "updated"})

        async def run() -> DownloadStats:
            async with httpx.AsyncClient(
                base_url=BASE_URL, transport=httpx.MockTransport(respond)
            ) as client:
                return await download_offline_db(
                    Path("ranges"),
                    directory=True,
                    end_prefix=1,
                    client=client,
                    etag_cache_path=Path("tags.json"),
                )

        stats = asyncio.run(run())
        assert stats.output_path == "ranges"
        assert list(other.iterdir()) == []
        assert (tmp_path / "ranges" / "00000.txt").read_text() == "B" * 35 + ":3\n"
        assert _load_index(tmp_path / "tags.json") == ({"00000": "updated"}, "sha1")

    @pytest.mark.parametrize("external", [False, True])
    def test_refresh_cannot_follow_retargeted_symlink_into_a_different_dump(
        self, tmp_path: Path, external: bool
    ) -> None:
        original, replacement = tmp_path / "sha1", tmp_path / "ntlm"
        for directory, width in [(original, 35), (replacement, 27)]:
            directory.mkdir()
            (directory / "00000.txt").write_text("A" * width + ":1\n")
        alias = tmp_path / "current"
        cache = tmp_path / "cache"
        cache.mkdir()
        try:
            alias.symlink_to(cache if external else original, target_is_directory=True)
        except OSError:
            pytest.skip("Directory symlinks unavailable")

        def respond(request: httpx.Request) -> httpx.Response:
            alias.unlink()
            alias.symlink_to(replacement, target_is_directory=True)
            return httpx.Response(200, text="B" * 35 + ":3\n", headers={"etag": "updated"})

        async def run() -> None:
            async with httpx.AsyncClient(
                base_url=BASE_URL, transport=httpx.MockTransport(respond)
            ) as client:
                await download_offline_db(
                    original if external else alias,
                    directory=True,
                    end_prefix=1,
                    client=client,
                    etag_cache_path=alias / DEFAULT_INDEX_FILENAME if external else None,
                )

        asyncio.run(run())
        assert (replacement / "00000.txt").read_text() == "A" * 27 + ":1\n"
        assert not (replacement / DEFAULT_INDEX_FILENAME).exists()
        assert (original / "00000.txt").read_text() == "B" * 35 + ":3\n"
        index = (cache if external else original) / DEFAULT_INDEX_FILENAME
        assert _load_index(index) == ({"00000": "updated"}, "sha1")

    @pytest.mark.parametrize("conversion", [False, True])
    def test_old_writer_replacing_directory_aborts_refresh_before_publication(
        self, tmp_path: Path, conversion: bool
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        (target / "00000.txt").write_text("A" * 35 + ":1\n")
        index = target / DEFAULT_INDEX_FILENAME
        index.write_text('{"mode":"sha1","etags":{}}')

        def respond(request: httpx.Request) -> httpx.Response:
            # Simulate a writer from before directory locking was supported.
            target.rename(tmp_path / "previous")
            target.mkdir()
            (target / "00000.txt").write_text("B" * 27 + ":2\n")
            index.write_text('{"mode":"ntlm","etags":{"00000":"other"}}')
            return httpx.Response(200, text="C" * (27 if conversion else 35) + ":3\n")

        async def run() -> None:
            async with httpx.AsyncClient(
                base_url=BASE_URL, transport=httpx.MockTransport(respond)
            ) as client:
                await download_offline_db(
                    target,
                    directory=True,
                    ntlm=conversion,
                    force=conversion,
                    end_prefix=1,
                    client=client,
                )

        with pytest.raises(OSError, match="directory changed"):
            asyncio.run(run())
        assert (target / "00000.txt").read_text() == "B" * 27 + ":2\n"
        assert _load_index(index) == ({"00000": "other"}, "ntlm")

    @pytest.mark.parametrize("cancel", [False, True])
    def test_refresh_excludes_mode_conversion_until_writer_exits(
        self, tmp_path: Path, cancel: bool
    ) -> None:
        target = tmp_path / "ranges"
        target.mkdir()
        index = target / DEFAULT_INDEX_FILENAME
        index.write_text('{"mode":"sha1","etags":{}}')
        shard = target / "00000.txt"
        shard.write_text("A" * 35 + ":7\n")
        pending = asyncio.Event()
        release = asyncio.Event()
        requests = []

        async def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if request.url.params.get("mode") == "ntlm":
                return httpx.Response(200, text="B" * 27 + ":2\n")
            pending.set()
            await release.wait()
            return httpx.Response(200, text="C" * 35 + ":3\n")

        async def run() -> None:
            async with httpx.AsyncClient(
                base_url=BASE_URL, transport=httpx.MockTransport(respond)
            ) as client:

                async def convert() -> None:
                    await download_offline_db(
                        Path("ranges"),
                        directory=True,
                        end_prefix=1,
                        ntlm=True,
                        force=True,
                        client=client,
                        etag_cache_path=tmp_path / "external.json",
                    )

                refresh = asyncio.create_task(
                    download_offline_db(target, directory=True, end_prefix=1, client=client)
                )
                await asyncio.wait_for(pending.wait(), timeout=5)
                try:
                    with pytest.raises(OSError, match="download"):
                        await convert()
                    assert len(requests) == 1
                    assert _load_index(index) == ({}, "sha1")
                    assert shard.read_text() == "A" * 35 + ":7\n"
                finally:
                    if cancel:
                        refresh.cancel()
                        with pytest.raises(asyncio.CancelledError):
                            await refresh
                    else:
                        release.set()
                        await refresh
                await convert()
                with OfflinePasswordsClient(target, ntlm=True) as reader:
                    assert reader.check_hash("00000" + "B" * 27) == 2

        asyncio.run(run())

    def test_retries_with_exponential_backoff_and_cap(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        # 7 failures (429, 500, RequestError, 502, 503, 504, 429) then 200 OK.
        # Backoff delays: 0.5, 1.0, 2.0, 4.0, 8.0, 10.0, 10.0.
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=429)
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=500)
        httpx_mock.add_exception(
            httpx.ConnectError("boom"),
            url=f"{BASE_URL}/range/00000",
        )
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=502)
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=503)
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=504)
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=429)
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", text=f"{'A' * 35}:42\n")

        sleeps: list[float] = []

        async def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)

        output = tmp_path / "db.txt"

        async def run() -> DownloadStats:
            return await download_offline_db(
                output,
                start_prefix=0,
                end_prefix=1,
                max_retries=7,
                sleep=fake_sleep,
            )

        stats = asyncio.run(run())
        assert stats.hashes_written == 1
        assert sleeps == [0.5, 1.0, 2.0, 4.0, 8.0, 10.0, 10.0]

    def test_unlimited_retries_when_max_retries_is_none(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        # 5 transient failures (past default MAX_RETRIES=3), covering both
        # httpx.RequestError and HTTP 429/5xx paths, followed by 200 OK.
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=503)
        httpx_mock.add_exception(
            httpx.ConnectError("transient"),
            url=f"{BASE_URL}/range/00000",
        )
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=429)
        httpx_mock.add_exception(
            httpx.ReadTimeout("slow"),
            url=f"{BASE_URL}/range/00000",
        )
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=503)
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", text=f"{'A' * 35}:123\n")

        sleeps: list[float] = []

        async def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)

        output = tmp_path / "unlimited.txt"

        async def run() -> DownloadStats:
            return await download_offline_db(
                output,
                start_prefix=0,
                end_prefix=1,
                max_retries=None,
                sleep=fake_sleep,
            )

        stats = asyncio.run(run())
        assert stats.prefixes_downloaded == 1
        assert stats.hashes_written == 1
        assert sleeps == [0.5, 1.0, 2.0, 4.0, 8.0]

    def test_retry_exhaustion_on_http_500_raises_hibp_error(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=500)
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=500)

        sleeps: list[float] = []

        async def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)

        async def run() -> None:
            await download_offline_db(
                tmp_path / "db.txt",
                start_prefix=0,
                end_prefix=1,
                max_retries=1,
                sleep=fake_sleep,
            )

        with pytest.raises(HIBPError, match="HTTP 500"):
            asyncio.run(run())
        assert sleeps == [0.5]

    def test_retry_exhaustion_on_request_error_raises_hibp_error(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        httpx_mock.add_exception(httpx.ReadTimeout("timeout"), url=f"{BASE_URL}/range/00000")

        async def fake_sleep(_seconds: float) -> None:
            return None

        async def run() -> None:
            await download_offline_db(
                tmp_path / "db.txt",
                start_prefix=0,
                end_prefix=1,
                max_retries=0,
                sleep=fake_sleep,
            )

        with pytest.raises(HIBPError, match="Request failed"):
            asyncio.run(run())

    @pytest.mark.parametrize("status_code", [400, 403, 404, 304])
    def test_non_retryable_status_raises_hibp_error_without_sleep(
        self, tmp_path: Path, httpx_mock: HTTPXMock, status_code: int
    ) -> None:
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=status_code)

        sleeps: list[float] = []

        async def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)

        async def run() -> None:
            await download_offline_db(
                tmp_path / "db.txt",
                start_prefix=0,
                end_prefix=1,
                max_retries=3,
                sleep=fake_sleep,
            )

        with pytest.raises(HIBPError, match=f"HTTP {status_code}"):
            asyncio.run(run())
        assert sleeps == []

    def test_external_client_not_closed_and_concurrency_bounded(self, tmp_path: Path) -> None:
        in_flight = 0
        max_seen = 0

        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal in_flight, max_seen
            in_flight += 1
            max_seen = max(max_seen, in_flight)
            await asyncio.sleep(0.01)
            in_flight -= 1
            return httpx.Response(200, text=f"{'A' * 35}:1\n")

        transport = httpx.MockTransport(handler)
        output = tmp_path / "db.txt"

        async def run() -> None:
            ext_client = httpx.AsyncClient(base_url=BASE_URL, transport=transport)
            stats = await download_offline_db(
                output,
                start_prefix=0,
                end_prefix=6,
                concurrency=2,
                client=ext_client,
            )
            assert stats.prefixes_downloaded == 6
            assert not ext_client.is_closed
            await ext_client.aclose()

        asyncio.run(run())
        assert max_seen <= 2
        assert max_seen == 2

    def test_bounded_worker_pool_spawns_only_concurrency_tasks(self, tmp_path: Path) -> None:
        in_flight = 0
        max_seen = 0

        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal in_flight, max_seen
            in_flight += 1
            max_seen = max(max_seen, in_flight)
            prefix = request.url.path.rsplit("/", 1)[-1]
            prefix_int = int(prefix, 16)
            await asyncio.sleep(0)
            in_flight -= 1
            return httpx.Response(200, text=f"{prefix_int:035X}:{prefix_int + 1}\n")

        transport = httpx.MockTransport(handler)
        output = tmp_path / "pool.txt"
        progress_events: list[tuple[int, int]] = []

        async def run() -> tuple[DownloadStats, int]:
            async with httpx.AsyncClient(base_url=BASE_URL, transport=transport) as ext_client:
                with patch.object(
                    asyncio, "create_task", wraps=asyncio.create_task
                ) as spy_create_task:
                    stats = await download_offline_db(
                        output,
                        start_prefix=0,
                        end_prefix=16,
                        concurrency=2,
                        client=ext_client,
                        on_progress=lambda done, total: progress_events.append((done, total)),
                    )
                    return stats, spy_create_task.call_count

        stats, task_count = asyncio.run(run())
        assert task_count == 2
        assert max_seen <= 2
        assert stats.prefixes_total == 16
        assert stats.prefixes_downloaded == 16
        assert stats.prefixes_cached == 0
        assert stats.hashes_written == 16
        assert progress_events == [(i, 16) for i in range(1, 17)]

        expected_lines = [f"{i:05X}{i:035X}:{i + 1}" for i in range(16)]
        assert output.read_bytes() == ("\r\n".join(expected_lines) + "\r\n").encode("ascii")

    def test_bounded_worker_pool_caps_workers_to_total_prefixes(self, tmp_path: Path) -> None:
        async def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text=f"{'A' * 35}:1\n")

        transport = httpx.MockTransport(handler)
        output = tmp_path / "small.txt"

        async def run() -> tuple[DownloadStats, int]:
            async with httpx.AsyncClient(base_url=BASE_URL, transport=transport) as ext_client:
                with patch.object(
                    asyncio, "create_task", wraps=asyncio.create_task
                ) as spy_create_task:
                    stats = await download_offline_db(
                        output,
                        start_prefix=0,
                        end_prefix=3,
                        concurrency=32,
                        client=ext_client,
                    )
                    return stats, spy_create_task.call_count

        stats, task_count = asyncio.run(run())
        assert task_count == 3
        assert stats.prefixes_total == 3
        assert stats.prefixes_downloaded == 3
        assert stats.hashes_written == 3

    def test_worker_error_cancels_sibling_workers_and_stops_remaining_prefixes(
        self, tmp_path: Path
    ) -> None:
        requested_prefixes: list[str] = []
        sibling_cancelled = False
        output = tmp_path / "cancelled.txt"

        async def run() -> None:
            nonlocal sibling_cancelled
            sibling_started = asyncio.Event()

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal sibling_cancelled
                prefix = request.url.path.rsplit("/", 1)[-1]
                requested_prefixes.append(prefix)
                if prefix == "00001":
                    sibling_started.set()
                    try:
                        await asyncio.sleep(10)
                    except asyncio.CancelledError:
                        sibling_cancelled = True
                        raise
                await sibling_started.wait()
                return httpx.Response(400)

            transport = httpx.MockTransport(handler)
            async with httpx.AsyncClient(base_url=BASE_URL, transport=transport) as ext_client:
                await download_offline_db(
                    output,
                    start_prefix=0,
                    end_prefix=16,
                    concurrency=2,
                    client=ext_client,
                )

        with pytest.raises(HIBPError, match="HTTP 400"):
            asyncio.run(run())

        assert sibling_cancelled is True
        assert set(requested_prefixes) == {"00000", "00001"}
        assert not output.exists()

    def test_task_cancellation_when_one_prefix_fails(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", status_code=400)
        httpx_mock.add_response(url=f"{BASE_URL}/range/00001", status_code=500)

        async def slow_sleep(_seconds: float) -> None:
            await asyncio.sleep(10)

        async def run() -> None:
            await download_offline_db(
                tmp_path / "db.txt",
                start_prefix=0,
                end_prefix=2,
                concurrency=2,
                max_retries=2,
                sleep=slow_sleep,
            )

        with pytest.raises(HIBPError, match="HTTP 400"):
            asyncio.run(run())

    def test_atomic_write_error_cleans_up_temp_file(
        self, tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        httpx_mock.add_response(url=f"{BASE_URL}/range/00000", text=f"{'A' * 35}:1\n")
        output = tmp_path / "db.txt"
        output.write_text("existing", encoding="utf-8")

        async def run() -> None:
            with patch.object(os, "replace", side_effect=OSError("disk full")):
                await download_offline_db(output, start_prefix=0, end_prefix=1)

        with pytest.raises(OSError, match="disk full"):
            asyncio.run(run())

        # Original file preserved and no leftover .tmp files in output or shard staging dirs.
        assert output.read_text(encoding="utf-8") == "existing"
        assert list(tmp_path.glob("*.tmp")) == []
        assert list((output.parent / f".{output.name}.part").rglob("*.tmp")) == []


@pytest.mark.parametrize("data", [b"\xff", b"[" * 50_000, b"9" * 5000])
def test_invalid_index_is_a_cache_miss(tmp_path: Path, data: bytes) -> None:
    index = tmp_path / "tags.json"
    index.write_bytes(data)
    assert _load_index(index) == ({}, None)


def test_index_cannot_replace_single_file_dump(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    target = tmp_path / "dump"
    target.write_bytes(b"original")
    httpx_mock.add_response(status_code=400, is_optional=True)
    with pytest.raises(ValueError, match="ETag"):
        asyncio.run(download_offline_db(target, end_prefix=1, etag_cache_path=target))
    assert target.read_bytes() == b"original"
    assert not httpx_mock.get_requests()


def test_single_file_no_overwrite_at_publication(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    target = tmp_path / "dump"
    httpx_mock.add_response(text="A" * 35 + ":7\n")

    def concurrent_writer(done: int, total: int) -> None:
        assert done == total
        target.write_bytes(b"other writer")

    with pytest.raises(FileExistsError):
        asyncio.run(
            download_offline_db(
                target, end_prefix=1, overwrite=False, on_progress=concurrent_writer
            )
        )
    assert target.read_bytes() == b"other writer"


@pytest.mark.skipif(os.name == "nt", reason="Windows rename already refuses replacement")
@pytest.mark.parametrize("competing_writer", [False, True])
def test_single_file_locked_rename_fallback(
    tmp_path: Path, httpx_mock: HTTPXMock, competing_writer: bool
) -> None:
    target = tmp_path / "dump"
    httpx_mock.add_response(text="A" * 35 + ":7\n")

    def on_progress(done: int, total: int) -> None:
        if competing_writer:
            target.write_bytes(b"other writer")

    with (
        patch("os.link", side_effect=PermissionError(errno.EPERM, "unsupported")),
        patch.object(offline_download_module, "try_exclusive_rename", return_value=False),
    ):
        download = download_offline_db(
            target, end_prefix=1, overwrite=False, on_progress=on_progress
        )
        if competing_writer:
            with pytest.raises(FileExistsError):
                asyncio.run(download)
            assert target.read_bytes() == b"other writer"
        else:
            asyncio.run(download)
            assert target.read_bytes() == b"00000" + b"A" * 35 + b":7\r\n"
    assert not offline_download_module._directory_marker(target).exists()


@pytest.mark.skipif(os.name == "nt", reason="Windows rename already refuses replacement")
def test_single_file_fallback_respects_publication_lock(tmp_path: Path) -> None:
    target = tmp_path / "dump"
    source = tmp_path / "staged"
    source.write_bytes(b"new")
    with (
        offline_download_module._lock_directory_name(target),
        patch("os.link", side_effect=OSError(errno.ENOTSUP, "unsupported")),
        patch.object(offline_download_module, "try_exclusive_rename", return_value=False),
        pytest.raises(OSError, match="Another offline download"),
    ):
        offline_download_module._publish_new_shard(source, target, locked=False)
    assert not target.exists()
    assert source.read_bytes() == b"new"


@pytest.mark.parametrize("length", [245, 250])
def test_dump_long_destination_name(tmp_path: Path, httpx_mock: HTTPXMock, length: int) -> None:
    target = tmp_path / ("a" * length)
    httpx_mock.add_response(text="A" * 35 + ":7\n")
    asyncio.run(download_offline_db(target, end_prefix=1))
    assert target.read_text().strip() == "00000" + "A" * 35 + ":7"


def _reject_long_names_like_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail ``stat`` with ERROR_INVALID_NAME for components over 255 characters, as NTFS does."""
    original = Path.stat

    def stat_like_windows(path: Path, *args: Any, **kwargs: Any) -> os.stat_result:
        if len(path.name) > 255:
            error: Any = OSError(errno.EINVAL, "The filename, directory name, or volume label")
            error.winerror = 123
            raise error
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", stat_like_windows)


def test_dump_long_destination_name_with_windows_error(
    tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    _reject_long_names_like_windows(monkeypatch)
    target = tmp_path / ("a" * 250)
    httpx_mock.add_response(text="A" * 35 + ":7\n")
    asyncio.run(download_offline_db(target, end_prefix=1))
    assert target.read_text().strip() == "00000" + "A" * 35 + ":7"


def test_dump_invalid_long_destination_name_fails_before_download(
    tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    _reject_long_names_like_windows(monkeypatch)
    # Windows reports exists() as False for such a name, where POSIX raises.
    monkeypatch.setattr(Path, "exists", lambda path: False)
    monkeypatch.setattr(Path, "is_dir", lambda path: False)
    with pytest.raises(OSError, match="volume label"):
        asyncio.run(download_offline_db(tmp_path / ("a" * 256), end_prefix=1))
    assert httpx_mock.get_requests() == []


def _simulate_case_insensitive_lookup(
    monkeypatch: pytest.MonkeyPatch, canonical: Path, actual: Path
) -> None:
    """Let lstat of the canonical name find the other spelling, as on macOS and Windows."""
    lstat = Path.lstat

    def fold_case(path: Path) -> os.stat_result:
        try:
            return lstat(path)
        except FileNotFoundError:
            if path != canonical:
                raise
            return lstat(actual)

    monkeypatch.setattr(Path, "lstat", fold_case)


def test_refresh_accepts_a_range_known_only_by_its_lowercase_name(
    tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path.resolve() / "ranges"
    target.mkdir()
    (target / "0000a.txt").write_text("A" * 35 + ":7\n")
    _simulate_case_insensitive_lookup(monkeypatch, target / "0000A.txt", target / "0000a.txt")
    httpx_mock.add_response(text="B" * 35 + ":2\n")

    stats = asyncio.run(download_offline_db(target, directory=True, start_prefix=10, end_prefix=11))

    assert stats.prefixes_downloaded == 1
    assert (target / "0000A.txt").read_text() == "B" * 35 + ":2\n"


@pytest.mark.parametrize("name", ["0000a.txt", "0000a.TXT"])
def test_refresh_keeps_an_unrecognized_file_under_a_range_name(
    tmp_path: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    target = tmp_path.resolve() / "ranges"
    target.mkdir()
    # A valid range under an unusable extension is still not one the reader would open.
    content = "notes\n" if name.endswith(".txt") else "A" * 35 + ":7\n"
    (target / name).write_text(content)
    _simulate_case_insensitive_lookup(monkeypatch, target / "0000A.txt", target / name)

    with pytest.raises(ValueError, match=f"unrecognized offline range file: .*{name}"):
        asyncio.run(download_offline_db(target, directory=True, start_prefix=10, end_prefix=11))

    assert [(p.name, p.read_text()) for p in target.iterdir()] == [(name, content)]
    assert not httpx_mock.get_requests()


def test_refresh_leaves_ranges_outside_the_selection_alone(
    tmp_path: Path, httpx_mock: HTTPXMock
) -> None:
    target = tmp_path / "ranges"
    target.mkdir()
    (target / "00005.txt").write_text("A" * 35 + ":7\n")
    httpx_mock.add_response(text="B" * 35 + ":2\n")

    asyncio.run(download_offline_db(target, directory=True, end_prefix=1))

    assert (target / "00005.txt").read_text() == "A" * 35 + ":7\n"
    assert (target / "00000.txt").read_text() == "B" * 35 + ":2\n"
    assert len(httpx_mock.get_requests()) == 1


def test_refresh_keeps_a_shard_written_during_its_request(
    tmp_path: Path, httpx_mock: HTTPXMock
) -> None:
    target = tmp_path / "ranges"
    target.mkdir()
    shard = target / "00000.txt"
    shard.write_text("A" * 35 + ":7\n")

    def concurrent_writer(request: httpx.Request) -> httpx.Response:
        shard.write_text("written by another process\n")
        return httpx.Response(200, text="B" * 35 + ":2\n")

    httpx_mock.add_callback(concurrent_writer)

    with pytest.raises(OSError, match="Offline range changed during refresh"):
        asyncio.run(download_offline_db(target, directory=True, end_prefix=1))

    assert shard.read_text() == "written by another process\n"
    assert not list(target.glob("*.tmp"))


def test_publication_without_hard_links_needs_no_lock_after_exclusive_rename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, destination = tmp_path / "staged", tmp_path / "dump"
    source.write_bytes(b"new")

    def no_links(src: Path, dst: Path) -> None:
        raise OSError(errno.EPERM, "unsupported")

    def exclusive_rename(src: Path, dst: Path) -> bool:
        os.rename(src, dst)
        return True

    monkeypatch.setattr(offline_download_module, "os", SimpleNamespace(name="posix", link=no_links))
    monkeypatch.setattr(offline_download_module, "try_exclusive_rename", exclusive_rename)
    lock = Mock(side_effect=AssertionError("the fallback lock is not needed"))
    monkeypatch.setattr(offline_download_module, "_lock_directory_name", lock)

    offline_download_module._publish_new_shard(source, destination, locked=False)

    assert destination.read_bytes() == b"new"
    assert not source.exists()


def test_macos_directory_metadata_copy_takes_attributes_and_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, staged = tmp_path / "source", tmp_path / "staged"
    source.mkdir()
    staged.mkdir()
    source.chmod(0o750)
    staged.chmod(0o700)
    monkeypatch.setattr(offline_download_module, "sys", SimpleNamespace(platform="darwin"))
    native = Mock()
    native.copyfile.return_value = 0

    with patch("ctypes.CDLL", return_value=native):
        offline_download_module._copy_directory_metadata(source, staged)

    # COPYFILE_XATTR | COPYFILE_ACL, without COPYFILE_DATA or COPYFILE_RECURSIVE.
    native.copyfile.assert_called_once_with(os.fsencode(source), os.fsencode(staged), None, 5)
    assert staged.stat().st_mode == source.stat().st_mode
