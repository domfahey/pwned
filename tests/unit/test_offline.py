from __future__ import annotations

import hashlib
import json
import os
import random
from pathlib import Path
from typing import Any

import pytest

from pwned._parsers import _md4
from pwned.models import PasswordChecker
from pwned.offline import OfflinePasswordsClient, _detect_directory_mode
from pwned.offline_index import build_bloom_filter, build_compact_index


def _sha1_hex(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def _ntlm_hex(password: str) -> str:
    return _md4(password.encode("utf-16-le")).upper()


def _write_dump(
    path: Path,
    entries: list[tuple[str, int]],
    *,
    newline: str = "\n",
    trailing_newline: bool = True,
) -> Path:
    sorted_entries = sorted(entries, key=lambda item: item[0])
    body = newline.join(f"{digest}:{count}" for digest, count in sorted_entries)
    if trailing_newline and body:
        body += newline
    path.write_bytes(body.encode("ascii"))
    return path


def _write_range_dir(
    directory: Path,
    entries: list[tuple[str, int]],
    *,
    newline: str = "\n",
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    grouped: dict[str, list[tuple[str, int]]] = {}
    for digest, count in entries:
        prefix = digest[:5].upper()
        suffix = digest[5:].upper()
        grouped.setdefault(prefix, []).append((suffix, count))
    for prefix, items in grouped.items():
        items.sort(key=lambda item: item[0])
        body = newline.join(f"{suffix}:{count}" for suffix, count in items) + newline
        (directory / f"{prefix}.txt").write_text(body, encoding="utf-8")
    return directory


class TestLifecycleAndErrors:
    def test_context_manager_and_close(self, tmp_path: Path) -> None:
        h = _sha1_hex("password")
        dump = _write_dump(tmp_path / "sha1.txt", [(h, 42)])

        with OfflinePasswordsClient(dump) as client:
            assert client.ntlm is False
            assert client.is_directory is False
            assert client.path == dump
            assert client.check_password("password") == 42

        with pytest.raises(ValueError):
            client.check_password("password")

    def test_explicit_close_and_str_path(self, tmp_path: Path) -> None:
        h = _sha1_hex("secret")
        dump = _write_dump(tmp_path / "sha1.txt", [(h, 7)])

        client = OfflinePasswordsClient(str(dump))
        assert client.is_directory is False
        assert client.check_hash(h) == 7
        client.close()
        client.close()  # idempotent

        with pytest.raises(ValueError):
            client.check_hash(h)

    def test_missing_file_raises_file_not_found(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            OfflinePasswordsClient(tmp_path / "missing.txt")


class TestDirectoryMode:
    def test_context_manager_and_close_on_directory(self, tmp_path: Path) -> None:
        h = _sha1_hex("password")
        dump_dir = _write_range_dir(tmp_path / "ranges", [(h, 42)])

        with OfflinePasswordsClient(dump_dir) as client:
            assert client.is_directory is True
            assert client.ntlm is False
            assert client.path == dump_dir
            assert client.check_password("password") == 42

        client_str = OfflinePasswordsClient(str(dump_dir))
        assert client_str.is_directory is True
        assert client_str.check_hash(h) == 42
        client_str.close()
        client_str.close()  # idempotent no-op

    def test_sha1_directory_lookups(self, tmp_path: Path) -> None:
        pw_hit = "password"
        pw_miss_same_prefix = "miss-same-prefix"
        pw_miss_other_prefix = "correct-horse-battery-staple"
        h_hit = _sha1_hex(pw_hit)
        h_same_prefix_miss = f"{h_hit[:5]}{'0' * 35}"
        if h_same_prefix_miss == h_hit:
            h_same_prefix_miss = f"{h_hit[:5]}{'1' * 35}"
        h_other_prefix_miss = _sha1_hex(pw_miss_other_prefix)

        dump_dir = _write_range_dir(
            tmp_path / "sha1_dir",
            [
                (h_hit, 3861493),
                (f"{h_hit[:5]}{'F' * 35}", 12),
                (_sha1_hex("second-hit"), 77),
            ],
            newline="\r\n",
        )

        with OfflinePasswordsClient(dump_dir, allow_partial=True) as client:
            checker: PasswordChecker = client
            assert client.is_directory is True
            assert checker.check_password(pw_hit) == 3861493
            assert checker.check_hash(h_hit) == 3861493
            assert client.check_password("second-hit") == 77
            assert client.check_password(pw_miss_same_prefix) == 0
            assert client.check_password(pw_miss_other_prefix) == 0
            assert client.check_hash(h_hit.lower()) == 3861493
            assert client.check_hash(f"  {h_hit.lower()}  ") == 3861493
            assert client.check_hash(h_same_prefix_miss) == 0
            assert client.check_hash(h_other_prefix_miss) == 0

            assert client.is_pwned(pw_hit) is True
            assert client.is_pwned(pw_hit, threshold=3861493) is True
            assert client.is_pwned(pw_hit, threshold=3861494) is False
            assert client.is_pwned(pw_miss_other_prefix) is False

            assert client.is_hash_pwned(h_hit) is True
            assert client.is_hash_pwned(h_hit, threshold=3861493) is True
            assert client.is_hash_pwned(h_hit, threshold=3861494) is False
            assert client.is_hash_pwned(h_same_prefix_miss) is False
            assert client.is_hash_pwned(h_other_prefix_miss) is False

            with pytest.raises(ValueError, match="ntlm"):
                client.check_password(pw_hit, ntlm=True)

    def test_ntlm_directory_lookups(self, tmp_path: Path) -> None:
        pw_hit = "Password123!"
        pw_miss = "not-in-ntlm-dir"
        h_hit = _ntlm_hex(pw_hit)
        h_same_prefix_miss = f"{h_hit[:5]}{'A' * 27}"
        if h_same_prefix_miss == h_hit:
            h_same_prefix_miss = f"{h_hit[:5]}{'B' * 27}"
        h_miss = _ntlm_hex(pw_miss)

        dump_dir = _write_range_dir(
            tmp_path / "ntlm_dir",
            [
                (h_hit, 150),
                (_ntlm_hex("other-ntlm"), 9),
            ],
        )

        with OfflinePasswordsClient(dump_dir, ntlm=True, allow_partial=True) as client:
            assert client.is_directory is True
            assert client.ntlm is True
            assert client.check_password(pw_hit) == 150
            assert client.check_password("other-ntlm") == 9
            assert client.check_password(pw_miss) == 0
            assert client.check_hash(h_hit.lower()) == 150
            assert client.check_hash(h_same_prefix_miss) == 0
            assert client.check_hash(h_miss) == 0

            assert client.is_pwned(pw_hit) is True
            assert client.is_pwned(pw_hit, threshold=150) is True
            assert client.is_pwned(pw_hit, threshold=151) is False
            assert client.is_pwned(pw_miss) is False

            assert client.is_hash_pwned(h_hit) is True
            assert client.is_hash_pwned(h_hit, threshold=150) is True
            assert client.is_hash_pwned(h_hit, threshold=151) is False
            assert client.is_hash_pwned(h_same_prefix_miss) is False
            assert client.is_hash_pwned(h_miss) is False

            with pytest.raises(ValueError, match="ntlm"):
                client.check_password(pw_hit, ntlm=False)

    def test_empty_directory_and_missing_prefix_file_returns_zero(self, tmp_path: Path) -> None:
        empty_dir = tmp_path / "empty_ranges"
        empty_dir.mkdir()

        with OfflinePasswordsClient(empty_dir, allow_partial=True) as client:
            assert client.is_directory is True
            assert client.check_password("password") == 0
            assert client.check_hash(_sha1_hex("password")) == 0
            assert client.is_pwned("password") is False
            assert client.is_hash_pwned(_sha1_hex("password")) is False

    def test_prefix_path_that_is_subdirectory_returns_zero(self, tmp_path: Path) -> None:
        h = _sha1_hex("password")
        dump_dir = tmp_path / "subdir_prefix"
        (dump_dir / f"{h[:5]}.txt").mkdir(parents=True)

        with OfflinePasswordsClient(dump_dir, allow_partial=True) as client:
            assert client.check_hash(h) == 0

    @pytest.mark.skipif(os.name == "nt", reason="Windows cannot remove the active cwd")
    def test_dot_reader_rejects_directory_replacement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        directory = _write_range_dir(tmp_path / "ranges", [("A" * 40, 7)])
        monkeypatch.chdir(directory)
        with OfflinePasswordsClient(".") as client:
            assert client.path == Path(".")
            assert client.check_hash("A" * 40) == 7
            previous = tmp_path / "previous"
            directory.rename(previous)
            _write_range_dir(directory, [("A" * 32, 2)])
            (previous / "AAAAA.txt").unlink()
            previous.rmdir()

            with pytest.raises(OSError):
                client.check_hash("A" * 40)

    @pytest.mark.skipif(os.name == "nt", reason="Windows cannot remove the active cwd")
    def test_new_dot_reader_rejects_detached_working_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        directory = _write_range_dir(tmp_path / "ranges", [("A" * 40, 7)])
        monkeypatch.chdir(directory)
        previous = tmp_path / "previous"
        directory.rename(previous)
        _write_range_dir(directory, [("A" * 32, 2)])
        (previous / "AAAAA.txt").unlink()
        previous.rmdir()

        with OfflinePasswordsClient(directory, ntlm=True) as reference:
            assert reference.check_hash("A" * 32) == 2
        with pytest.raises(OSError):
            OfflinePasswordsClient(".", ntlm=True)

    def test_relative_directory_stays_bound_after_chdir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _write_range_dir(tmp_path / "ranges", [("A" * 40, 7)])
        monkeypatch.chdir(tmp_path)
        with OfflinePasswordsClient("ranges") as client:
            assert client.path == Path("ranges")
            elsewhere = tmp_path / "elsewhere"
            elsewhere.mkdir()
            _write_range_dir(elsewhere / "ranges", [("A" * 40, 2)])
            monkeypatch.chdir(elsewhere)
            assert client.check_hash("A" * 40) == 7

    def test_mode_detection_ignores_a_symlinked_legacy_shard(self, tmp_path: Path) -> None:
        unrelated = tmp_path / "unrelated"
        unrelated.write_text("A" * 35 + ":7\n", encoding="utf-8")
        directory = tmp_path / "ranges"
        directory.mkdir()
        try:
            (directory / "0000a.txt").symlink_to(unrelated)
        except OSError:
            pytest.skip("Symbolic links unavailable")

        assert _detect_directory_mode(directory) is None

    def test_open_rejects_a_mode_observed_only_during_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        original = _write_range_dir(tmp_path / "ranges", [("A" * 40, 7)])
        replacement = _write_range_dir(tmp_path / "replacement", [("B" * 32, 2)])
        modes = iter([replacement, original])

        def transient_mode(path: Path) -> str | None:
            # The replacement is visible during the first probe only.
            return _detect_directory_mode(next(modes, path))

        monkeypatch.setattr("pwned.offline._detect_directory_mode", transient_mode)
        with pytest.raises(OSError, match="reopen"):
            OfflinePasswordsClient(original, ntlm=True)

    @pytest.mark.parametrize("replacement_has_prefix", [True, False])
    def test_lookup_rejects_replacement_shard_during_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replacement_has_prefix: bool
    ) -> None:
        digest = "A" * 40
        directory = _write_range_dir(tmp_path / "ranges", [(digest, 7)])
        replacement = _write_range_dir(
            tmp_path / "replacement", [("A" * 32 if replacement_has_prefix else "B" * 32, 2)]
        )
        shard = directory / "AAAAA.txt"
        original_open = Path.open

        def open_during_rollback(path: Path, *args: Any, **kwargs: Any) -> Any:
            # The open observes the replacement, then the path resolves to the restored dump.
            return original_open(
                replacement / path.name if path == shard else path, *args, **kwargs
            )

        with OfflinePasswordsClient(directory) as client:
            with monkeypatch.context() as patch:
                patch.setattr(Path, "open", open_during_rollback)
                with pytest.raises(OSError, match="reopen"):
                    client.check_hash(digest)
            assert client.check_hash(digest) == 7

    def test_lookup_rejects_temporary_shard_disappearance(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        digest = "A" * 40
        directory = _write_range_dir(tmp_path / "ranges", [(digest, 7)])
        shard = directory / "AAAAA.txt"
        original_stat = Path.stat
        disappeared = False

        def stat_during_rollback(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
            nonlocal disappeared
            if path == shard and not disappeared:
                disappeared = True
                raise FileNotFoundError
            return original_stat(path, follow_symlinks=follow_symlinks)

        with OfflinePasswordsClient(directory) as client:
            monkeypatch.setattr(Path, "stat", stat_during_rollback)
            with pytest.raises(OSError, match="reopen"):
                client.check_hash(digest)
            assert client.check_hash(digest) == 7

    def test_padded_zero_count_entries_ignored(self, tmp_path: Path) -> None:
        h_padded = _sha1_hex("padded-only")
        h_real = f"{h_padded[:5]}{'B' * 35}"
        dump_dir = _write_range_dir(
            tmp_path / "padded_dir",
            [
                (h_padded, 0),
                (h_real, 5),
            ],
        )

        with OfflinePasswordsClient(dump_dir) as client:
            assert client.check_password("padded-only") == 0
            assert client.check_hash(h_padded) == 0
            assert client.is_pwned("padded-only") is False
            assert client.is_hash_pwned(h_padded) is False
            assert client.check_hash(h_real) == 5

    def test_case_insensitive_suffixes_and_malformed_lines(self, tmp_path: Path) -> None:
        h = _sha1_hex("mixed-case-entry")
        dump_dir = tmp_path / "mixed_case_dir"
        dump_dir.mkdir()
        prefix_file = dump_dir / f"{h[:5]}.txt"
        prefix_file.write_text(
            f"not-a-valid-line\n:12\n{h[5:].lower()}:99\n{'A' * 35}:notanint\n",
            encoding="utf-8",
        )

        with OfflinePasswordsClient(dump_dir) as client:
            assert client.check_password("mixed-case-entry") == 99
            assert client.check_hash(h) == 99
            assert client.check_hash(f"{h[:5]}{'A' * 35}") == 0

    def test_directory_mode_mismatch_raises_value_error(self, tmp_path: Path) -> None:
        sha1_dir = _write_range_dir(tmp_path / "sha1_indexed", [(_sha1_hex("password"), 10)])
        (sha1_dir / ".pwned-index.json").write_text('{"mode":"sha1","etags":{}}', encoding="utf-8")
        with OfflinePasswordsClient(sha1_dir, ntlm=False) as client:
            assert client.check_password("password") == 10
        with pytest.raises(ValueError, match="SHA1 hashes.*NTLM mode"):
            OfflinePasswordsClient(sha1_dir, ntlm=True)

        ntlm_dir = _write_range_dir(tmp_path / "ntlm_indexed", [(_ntlm_hex("password"), 20)])
        (ntlm_dir / ".pwned-index.json").write_text('{"mode":"ntlm","etags":{}}', encoding="utf-8")
        with OfflinePasswordsClient(ntlm_dir, ntlm=True) as client:
            assert client.check_password("password") == 20
        with pytest.raises(ValueError, match="NTLM hashes.*SHA1 mode"):
            OfflinePasswordsClient(ntlm_dir, ntlm=False)

    def test_legacy_default_index_cannot_hide_the_actual_hash_mode(self, tmp_path: Path) -> None:
        db = _write_range_dir(tmp_path / "legacy", [("A" * 32, 7)])
        (db / ".pwned-index.json").write_text('{"mode":"sha1","etags":{}}')
        with pytest.raises(ValueError, match="NTLM hashes.*SHA1 mode"):
            OfflinePasswordsClient(db)
        with OfflinePasswordsClient(db, ntlm=True) as reader:
            assert reader.check_hash("A" * 32) == 7

    def test_replaced_shard_with_another_mode_is_not_a_clean_result(self, tmp_path: Path) -> None:
        db = _write_range_dir(tmp_path / "ranges", [("A" * 40, 7)])
        with OfflinePasswordsClient(db) as reader:
            (db / "AAAAA.txt").write_text("B" * 27 + ":2\n")
            with pytest.raises(OSError, match="hash mode"):
                reader.check_hash("A" * 40)

    def test_directory_mode_check_reads_bounded_bytes_for_large_index(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Large index (> 8 KiB) with "mode" at the head (compact format).
        head_dir = _write_range_dir(tmp_path / "large_head", [(_ntlm_hex("password"), 7)])
        big_etags = {f"{i:05X}": f'"etag-{i}"' for i in range(400)}
        head_index = head_dir / ".pwned-index.json"
        head_index.write_text(
            json.dumps({"mode": "ntlm", "etags": big_etags}, separators=(",", ":")),
            encoding="utf-8",
        )
        assert head_index.stat().st_size > 4096

        # Large index (> 8 KiB) with "mode" at the tail (sort_keys=True format).
        tail_dir = _write_range_dir(tmp_path / "large_tail", [(_ntlm_hex("password"), 7)])
        tail_index = tail_dir / ".pwned-index.json"
        tail_index.write_text(
            json.dumps({"etags": big_etags, "mode": "ntlm"}, sort_keys=True, indent=2),
            encoding="utf-8",
        )
        assert tail_index.stat().st_size > 4096

        # Small index with "mode" at the tail (fits within single sniff read).
        small_tail_dir = _write_range_dir(tmp_path / "small_tail", [(_ntlm_hex("password"), 7)])
        (small_tail_dir / ".pwned-index.json").write_text(
            '{"etags": {}, "mode": "ntlm"}',
            encoding="utf-8",
        )

        # Ensure Path.read_text is never used on the large index files.
        real_read_text = Path.read_text

        def forbid_index_read_text(self: Path, *args: object, **kwargs: object) -> str:
            if self.name == ".pwned-index.json":
                raise AssertionError("full index read_text should never be called")
            return real_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(Path, "read_text", forbid_index_read_text)

        for d in (head_dir, tail_dir, small_tail_dir):
            with OfflinePasswordsClient(d, ntlm=True) as client:
                assert client.check_password("password") == 7
            with pytest.raises(ValueError, match="NTLM hashes.*SHA1 mode"):
                OfflinePasswordsClient(d, ntlm=False)

    @pytest.mark.parametrize(
        "index_content",
        [
            '{"00000": "etag"}',
            '{"mode": "md5", "etags": {}}',
            '["not", "a", "dict"]',
            "{not valid json",
        ],
    )
    def test_directory_ignores_legacy_or_invalid_index_metadata(
        self, tmp_path: Path, index_content: str
    ) -> None:
        dump_dir = _write_range_dir(tmp_path / "legacy_dir", [(_sha1_hex("password"), 5)])
        (dump_dir / ".pwned-index.json").write_text(index_content, encoding="utf-8")
        with OfflinePasswordsClient(dump_dir) as client:
            assert client.check_password("password") == 5

    def test_directory_ignores_unreadable_index_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dump_dir = _write_range_dir(tmp_path / "unreadable_dir", [(_sha1_hex("password"), 5)])
        index_path = dump_dir / ".pwned-index.json"
        index_path.write_text('{"mode": "ntlm"}', encoding="utf-8")
        real_open = Path.open

        def flaky_open(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self == index_path:
                raise OSError("permission denied")
            return real_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", flaky_open)
        with OfflinePasswordsClient(dump_dir) as client:
            assert client.check_password("password") == 5


class TestEmptyAndSingleLineFiles:
    def test_empty_file_returns_zero(self, tmp_path: Path) -> None:
        dump = tmp_path / "empty.txt"
        dump.write_bytes(b"")

        with OfflinePasswordsClient(dump, allow_partial=True) as client:
            assert client.check_password("password") == 0
            assert client.check_hash(_sha1_hex("password")) == 0
            assert client.is_pwned("password") is False
            assert client.is_hash_pwned(_sha1_hex("password")) is False

    def test_single_line_hit_and_misses(self, tmp_path: Path) -> None:
        mid_hash = "5" * 40
        dump = _write_dump(tmp_path / "single.txt", [(mid_hash, 123)], trailing_newline=False)

        with OfflinePasswordsClient(dump, allow_partial=True) as client:
            assert client.check_hash(mid_hash) == 123
            assert client.check_hash("4" * 40) == 0
            assert client.check_hash("6" * 40) == 0


class TestBoundaryAndLineEndings:
    @pytest.mark.parametrize(
        ("newline", "trailing_newline"),
        [
            ("\n", True),
            ("\n", False),
            ("\r\n", True),
            ("\r\n", False),
        ],
    )
    def test_hits_and_misses_across_line_endings(
        self,
        tmp_path: Path,
        newline: str,
        trailing_newline: bool,
    ) -> None:
        entries = [
            ("1" * 40, 10),
            ("3" * 40, 200),
            ("5" * 40, 3000),
            ("7" * 40, 40000),
            ("9" * 40, 5),
        ]
        dump = _write_dump(
            tmp_path / "bounds.txt",
            entries,
            newline=newline,
            trailing_newline=trailing_newline,
        )

        with OfflinePasswordsClient(dump, allow_partial=True) as client:
            # First, middle, last line hits
            assert client.check_hash("1" * 40) == 10
            assert client.check_hash("5" * 40) == 3000
            assert client.check_hash("9" * 40) == 5
            # Remaining hits
            assert client.check_hash("3" * 40) == 200
            assert client.check_hash("7" * 40) == 40000
            # Miss before first, misses between lines, miss after last
            assert client.check_hash("0" * 40) == 0
            assert client.check_hash("2" * 40) == 0
            assert client.check_hash("4" * 40) == 0
            assert client.check_hash("6" * 40) == 0
            assert client.check_hash("8" * 40) == 0
            assert client.check_hash("A" * 40) == 0


class TestSha1Mode:
    def test_sha1_methods(self, tmp_path: Path) -> None:
        pw_hit = "password"
        pw_miss = "correct-horse-battery-staple"
        h_hit = _sha1_hex(pw_hit)
        h_miss = _sha1_hex(pw_miss)
        dump = _write_dump(
            tmp_path / "sha1.txt",
            [
                ("0" * 40, 1),
                (h_hit, 3861493),
                ("F" * 40, 99),
            ],
        )

        with OfflinePasswordsClient(dump, allow_partial=True) as client:
            assert client.check_password(pw_hit) == 3861493
            assert client.check_password(pw_miss) == 0
            assert client.check_hash(h_hit.lower()) == 3861493
            assert client.check_hash(f"  {h_hit.lower()}  ") == 3861493
            assert client.check_hash(h_miss) == 0

            assert client.is_pwned(pw_hit) is True
            assert client.is_pwned(pw_hit, threshold=3861493) is True
            assert client.is_pwned(pw_hit, threshold=3861494) is False
            assert client.is_pwned(pw_miss) is False

            assert client.is_hash_pwned(h_hit) is True
            assert client.is_hash_pwned(h_hit, threshold=3861493) is True
            assert client.is_hash_pwned(h_hit, threshold=3861494) is False
            assert client.is_hash_pwned(h_miss) is False


class TestNtlmMode:
    def test_ntlm_methods(self, tmp_path: Path) -> None:
        pw_hit = "Password123!"
        pw_miss = "not-in-ntlm-dump"
        h_hit = _ntlm_hex(pw_hit)
        h_miss = _ntlm_hex(pw_miss)
        dump = _write_dump(
            tmp_path / "ntlm.txt",
            [
                ("0" * 32, 2),
                (h_hit, 150),
                ("F" * 32, 8),
            ],
        )

        with OfflinePasswordsClient(dump, ntlm=True, allow_partial=True) as client:
            assert client.ntlm is True
            assert client.check_password(pw_hit) == 150
            assert client.check_password(pw_miss) == 0
            assert client.check_hash(h_hit.lower()) == 150
            assert client.check_hash(h_miss) == 0

            assert client.is_pwned(pw_hit) is True
            assert client.is_pwned(pw_hit, threshold=150) is True
            assert client.is_pwned(pw_hit, threshold=151) is False
            assert client.is_pwned(pw_miss) is False

            assert client.is_hash_pwned(h_hit) is True
            assert client.is_hash_pwned(h_hit, threshold=150) is True
            assert client.is_hash_pwned(h_hit, threshold=151) is False
            assert client.is_hash_pwned(h_miss) is False


class TestProtocolAndKwargsCompatibility:
    def test_sha1_ntlm_kwarg_and_protocol(self, tmp_path: Path) -> None:
        h = _sha1_hex("alpha")
        dump = _write_dump(tmp_path / "sha1.txt", [(h, 12)])

        with OfflinePasswordsClient(dump, ntlm=False) as client:
            checker: PasswordChecker = client
            assert checker.check_password("alpha") == 12
            assert checker.check_hash(h) == 12
            assert client.check_password("alpha", ntlm=None, pad=True) == 12
            assert client.check_password("alpha", ntlm=False, pad=True) == 12
            assert client.check_hash(h, ntlm=False, pad=True) == 12
            assert client.is_pwned("alpha", ntlm=False, pad=True) is True
            assert client.is_hash_pwned(h, ntlm=False, pad=True) is True

            with pytest.raises(ValueError, match="ntlm"):
                client.check_password("alpha", ntlm=True)
            with pytest.raises(ValueError, match="ntlm"):
                client.check_hash(h, ntlm=True)
            with pytest.raises(ValueError, match="ntlm"):
                client.is_pwned("alpha", ntlm=True)
            with pytest.raises(ValueError, match="ntlm"):
                client.is_hash_pwned(h, ntlm=True)

    def test_ntlm_kwarg_and_protocol(self, tmp_path: Path) -> None:
        h = _ntlm_hex("alpha")
        dump = _write_dump(tmp_path / "ntlm.txt", [(h, 19)])

        with OfflinePasswordsClient(dump, ntlm=True) as client:
            checker: PasswordChecker = client
            assert checker.check_password("alpha") == 19
            assert checker.check_hash(h) == 19
            assert client.check_password("alpha", ntlm=None, pad=True) == 19
            assert client.check_password("alpha", ntlm=True, pad=True) == 19
            assert client.check_hash(h, ntlm=True, pad=True) == 19
            assert client.is_pwned("alpha", ntlm=True, pad=True) is True
            assert client.is_hash_pwned(h, ntlm=True, pad=True) is True

            with pytest.raises(ValueError, match="ntlm"):
                client.check_password("alpha", ntlm=False)
            with pytest.raises(ValueError, match="ntlm"):
                client.check_hash(h, ntlm=False)
            with pytest.raises(ValueError, match="ntlm"):
                client.is_pwned("alpha", ntlm=False)
            with pytest.raises(ValueError, match="ntlm"):
                client.is_hash_pwned(h, ntlm=False)


class TestValidation:
    @pytest.mark.parametrize(
        "bad_hash",
        [
            "",
            "ABC",
            "0" * 32,  # NTLM length passed to SHA-1 client
            "0" * 39,
            "0" * 41,
            "G" * 40,
            ("0" * 39) + "!",
        ],
    )
    def test_invalid_sha1_hash_raises(self, tmp_path: Path, bad_hash: str) -> None:
        dump = _write_dump(tmp_path / "sha1.txt", [("0" * 40, 1)])
        with OfflinePasswordsClient(dump) as client:
            with pytest.raises(ValueError):
                client.check_hash(bad_hash)
            with pytest.raises(ValueError):
                client.is_hash_pwned(bad_hash)

    @pytest.mark.parametrize(
        "bad_hash",
        [
            "",
            "0" * 31,
            "0" * 33,
            "0" * 40,  # SHA-1 length passed to NTLM client
            "Z" * 32,
        ],
    )
    def test_invalid_ntlm_hash_raises(self, tmp_path: Path, bad_hash: str) -> None:
        dump = _write_dump(tmp_path / "ntlm.txt", [("0" * 32, 1)])
        with OfflinePasswordsClient(dump, ntlm=True) as client:
            with pytest.raises(ValueError):
                client.check_hash(bad_hash)
            with pytest.raises(ValueError):
                client.is_hash_pwned(bad_hash)

    @pytest.mark.parametrize("bad_threshold", [0, -1, -100])
    def test_invalid_threshold_raises(self, tmp_path: Path, bad_threshold: int) -> None:
        h = "0" * 40
        dump = _write_dump(tmp_path / "sha1.txt", [(h, 1)])
        with OfflinePasswordsClient(dump) as client:
            with pytest.raises(ValueError, match="threshold"):
                client.is_pwned("anything", threshold=bad_threshold)
            with pytest.raises(ValueError, match="threshold"):
                client.is_hash_pwned(h, threshold=bad_threshold)


class TestMalformedLines:
    @pytest.mark.parametrize("bad", ["", "no colon", "not-a-hash:7", "\n\n" + "!" * 500])
    @pytest.mark.parametrize("ntlm", [False, True])
    def test_bad_probe_does_not_hide_neighbors(self, tmp_path: Path, bad: str, ntlm: bool) -> None:
        width = 32 if ntlm else 40
        a, b = "A" * width, "B" * width
        path = tmp_path / "data.txt"
        path.write_text(f"{a}:7\n{bad}\n{b}:8\n")
        with OfflinePasswordsClient(path, ntlm=ntlm, allow_partial=True) as client:
            assert client.check_hash(a) == 7
            assert client.check_hash(b) == 8
            assert client.check_hash("C" * width) == 0

    @pytest.mark.parametrize("directory", [True, False])
    @pytest.mark.parametrize("ntlm", [True, False])
    def test_unindexed_mode_mismatch(self, tmp_path: Path, directory: bool, ntlm: bool) -> None:
        digest = "A" * (32 if ntlm else 40)
        write = _write_range_dir if directory else _write_dump
        path = write(tmp_path / "dump", [(digest, 7)])
        source = path / "AAAAA.txt" if directory else path
        source.write_text("AB:1\n" + source.read_text())
        with pytest.raises(ValueError, match="mode"):
            OfflinePasswordsClient(path, ntlm=not ntlm)

    def test_missing_colon_returns_zero(self, tmp_path: Path) -> None:
        h = "A" * 40
        dump = tmp_path / "malformed.txt"
        dump.write_bytes(f"{h}\n".encode("ascii"))

        with OfflinePasswordsClient(dump, allow_partial=True) as client:
            assert client.check_hash(h) == 0

    @pytest.mark.parametrize("count_str", ["notanumber", "12x", ""])
    def test_non_int_count_on_matched_hash_fails_closed(
        self, tmp_path: Path, count_str: str
    ) -> None:
        h = "B" * 40
        dump = tmp_path / "malformed.txt"
        dump.write_bytes(f"{h}:{count_str}\n".encode("ascii"))

        with OfflinePasswordsClient(dump) as client, pytest.raises(OSError, match="count"):
            client.check_hash(h)

    @pytest.mark.parametrize("count_str", ["0", "-1", "-999"])
    def test_non_positive_count_returns_zero(self, tmp_path: Path, count_str: str) -> None:
        h = "C" * 40
        dump = tmp_path / "malformed.txt"
        dump.write_bytes(f"{h}:{count_str}\n".encode("ascii"))

        with OfflinePasswordsClient(dump) as client:
            assert client.check_hash(h) == 0

    def test_long_malformed_line_exceeding_chunk_size(self, tmp_path: Path) -> None:
        h = "D" * 40
        dump = tmp_path / "long.txt"
        dump.write_bytes((f"{h}:" + ("x" * 600) + "\n").encode("ascii"))

        with OfflinePasswordsClient(dump) as client, pytest.raises(OSError, match="count"):
            client.check_hash(h)


def _random_digest(rng: random.Random, width: int) -> str:
    return f"{rng.getrandbits(width * 4):0{width}X}"


def _malformed_dump_line(rng: random.Random, width: int) -> str:
    kind = rng.randrange(6)
    if kind == 0:
        return ""
    if kind == 1:
        return "no colon"
    if kind == 2:
        return f"{'G' * width}:7"
    if kind == 3:
        return f"{_random_digest(rng, width)}:notanumber"
    if kind == 4:
        return _random_digest(rng, width)
    return f"{_random_digest(rng, max(1, width // 2))}:xyz"


def _write_malformed_text_dump(
    path: Path,
    entries: list[tuple[str, int]],
    rng: random.Random,
    *,
    newline: str,
) -> Path:
    width = len(entries[0][0]) if entries else 40
    lines = [f"{digest}:{count}" for digest, count in entries]
    for _ in range(rng.randint(8, 24)):
        lines.insert(rng.randrange(len(lines) + 1), _malformed_dump_line(rng, width))
    body = newline.join(lines)
    if rng.random() < 0.85:
        body += newline
    path.write_bytes(body.encode("ascii"))
    return path


def _write_malformed_range_dir(
    directory: Path,
    entries: list[tuple[str, int]],
    rng: random.Random,
    *,
    newline: str,
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    grouped: dict[str, list[tuple[str, int]]] = {}
    for digest, count in entries:
        grouped.setdefault(digest[:5], []).append((digest[5:], count))
    width = len(entries[0][0]) if entries else 40
    suffix_width = width - 5
    for prefix, items in grouped.items():
        items.sort(key=lambda item: item[0])
        lines = [f"{suffix}:{count}" for suffix, count in items]
        for _ in range(rng.randint(1, 4)):
            lines.insert(rng.randrange(len(lines) + 1), _malformed_dump_line(rng, suffix_width))
        (directory / f"{prefix}.txt").write_bytes((newline.join(lines) + newline).encode("ascii"))
    return directory


class TestRandomizedMalformedLookups:
    @pytest.mark.parametrize("seed", [1, 7, 19, 42])
    @pytest.mark.parametrize("ntlm", [False, True])
    def test_text_and_directory_match_reference(
        self, tmp_path: Path, seed: int, ntlm: bool
    ) -> None:
        rng = random.Random(seed + (1000 if ntlm else 0))  # noqa: S311
        width = 32 if ntlm else 40
        reference: dict[str, int] = {}
        while len(reference) < 36:
            reference[_random_digest(rng, width)] = rng.randint(1, 10_000)
        entries = sorted(reference.items())
        newline = "\r\n" if seed % 2 else "\n"
        text = _write_malformed_text_dump(tmp_path / "dump.txt", entries, rng, newline=newline)
        directory = _write_malformed_range_dir(tmp_path / "ranges", entries, rng, newline=newline)
        misses = [_random_digest(rng, width) for _ in range(12)]
        misses = [digest for digest in misses if digest not in reference]

        for source in (text, directory):
            with OfflinePasswordsClient(source, ntlm=ntlm, allow_partial=True) as client:
                for digest, count in reference.items():
                    assert client.check_hash(digest) == count
                for digest in misses:
                    assert client.check_hash(digest) == 0

    @pytest.mark.parametrize("ntlm", [False, True])
    def test_all_backends_agree_with_reference(self, tmp_path: Path, ntlm: bool) -> None:
        rng = random.Random(2026 + int(ntlm))  # noqa: S311
        width = 32 if ntlm else 40
        reference: dict[str, int] = {}
        while len(reference) < 40:
            reference[_random_digest(rng, width)] = rng.randint(1, 500)
        entries = sorted(reference.items())
        text = _write_malformed_text_dump(tmp_path / "dump.txt", entries, rng, newline="\r\n")
        directory = _write_malformed_range_dir(tmp_path / "ranges", entries, rng, newline="\n")
        clean = _write_dump(tmp_path / "clean.txt", entries, newline="\r\n")
        compact = tmp_path / "index.pwnb"
        bloom = tmp_path / "filter.pwnl"
        build_compact_index(clean, compact, ntlm=ntlm, allow_partial=True)
        build_bloom_filter(compact, bloom, ntlm=ntlm, false_positive_rate=0.01, allow_partial=True)
        misses = [_random_digest(rng, width) for _ in range(16)]
        misses = [digest for digest in misses if digest not in reference]

        for source in (text, directory, compact):
            with OfflinePasswordsClient(source, ntlm=ntlm, allow_partial=True) as client:
                for digest, count in reference.items():
                    assert client.check_hash(digest) == count
                for digest in misses:
                    assert client.check_hash(digest) == 0

        with OfflinePasswordsClient(bloom, ntlm=ntlm, allow_partial=True) as client:
            for digest in reference:
                assert client.check_hash(digest) == 1
            for digest in misses:
                assert client.check_hash(digest) in (0, 1)


class TestLargeSortedFixture:
    @pytest.mark.parametrize("ntlm", [True, False])
    def test_all_backends_preserve_reference_membership(self, tmp_path: Path, ntlm: bool) -> None:
        width = 32 if ntlm else 40
        entries = [
            (prefix + f"{i:0{width - 5}X}", 10 ** (i % 7) + i)
            for prefix in ("00000", "00001", "ABCDE", "FFFFF")
            for i in range(0, 97, 2)
        ]
        text = _write_dump(tmp_path / "dump", entries, newline="\r\n\r\n", trailing_newline=False)
        directory = _write_range_dir(tmp_path / "ranges", entries)
        compact = tmp_path / "index.pwnb"
        bloom = tmp_path / "filter.pwnl"
        build_compact_index(directory, compact, allow_partial=True)
        build_bloom_filter(compact, bloom, allow_partial=True)
        for source in (text, directory, compact, bloom):
            with OfflinePasswordsClient(source, ntlm=ntlm, allow_partial=True) as reader:
                for digest, count in entries:
                    assert reader.check_hash(digest) == (1 if source == bloom else count)
                    if source != bloom:
                        assert reader.check_hash(f"{int(digest, 16) + 1:0{width}X}") == 0

    def test_500_sorted_sha1_entries(self, tmp_path: Path) -> None:
        entries = [(_sha1_hex(f"pw-{i:04d}"), (i + 1) * (10 ** (i % 6))) for i in range(500)]
        dump = _write_dump(tmp_path / "large_sha1.txt", entries, newline="\r\n")

        with OfflinePasswordsClient(dump, allow_partial=True) as client:
            for digest, expected in entries:
                assert client.check_hash(digest) == expected
            for i in range(0, 500, 25):
                assert client.check_password(f"pw-{i:04d}") == (i + 1) * (10 ** (i % 6))
            assert client.check_hash("0" * 40) == 0
            assert client.check_hash("F" * 40) == 0
            assert client.check_password("pw-not-present") == 0

    def test_500_sorted_ntlm_entries(self, tmp_path: Path) -> None:
        entries = [(_ntlm_hex(f"ntlm-{i:04d}"), i + 1) for i in range(500)]
        dump = _write_dump(tmp_path / "large_ntlm.txt", entries, newline="\n")

        with OfflinePasswordsClient(dump, ntlm=True, allow_partial=True) as client:
            for digest, expected in entries:
                assert client.check_hash(digest) == expected
            for i in range(0, 500, 50):
                assert client.check_password(f"ntlm-{i:04d}") == i + 1
            assert client.check_hash("0" * 32) == 0
            assert client.check_hash("F" * 32) == 0


class TestCompactAndBloomFormats:
    def test_format_property_for_text_and_directory(self, tmp_path: Path) -> None:
        h = _sha1_hex("password")
        dump_file = _write_dump(tmp_path / "sha1.txt", [(h, 12)])
        dump_dir = _write_range_dir(tmp_path / "ranges", [(h, 12)])

        with OfflinePasswordsClient(dump_file) as text_client:
            assert text_client.format == "text"
            assert text_client.is_directory is False

        with OfflinePasswordsClient(dump_dir) as dir_client:
            assert dir_client.format == "directory"
            assert dir_client.is_directory is True

    def test_compact_sha1_transparent_lookups_and_lifecycle(self, tmp_path: Path) -> None:
        pw_hit = "password"
        pw_miss = "correct-horse-battery-staple"
        h_hit = _sha1_hex(pw_hit)
        h_miss = _sha1_hex(pw_miss)
        text_dump = _write_dump(
            tmp_path / "sha1.txt",
            [(h_hit, 3_861_493), (_sha1_hex("second"), 42)],
        )
        compact_path = tmp_path / "sha1.pwned-bin"
        build_compact_index(text_dump, compact_path, allow_partial=True)

        with OfflinePasswordsClient(compact_path, allow_partial=True) as client:
            checker: PasswordChecker = client
            assert client.format == "compact"
            assert client.is_directory is False
            assert client.ntlm is False
            assert client.path == compact_path

            assert checker.check_password(pw_hit) == 3_861_493
            assert checker.check_hash(h_hit) == 3_861_493
            assert client.check_hash(f"  {h_hit.lower()}  ") == 3_861_493
            assert client.check_password("second") == 42
            assert client.check_password(pw_miss) == 0
            assert client.check_hash(h_miss) == 0

            assert client.is_pwned(pw_hit) is True
            assert client.is_pwned(pw_hit, threshold=3_861_493) is True
            assert client.is_pwned(pw_hit, threshold=3_861_494) is False
            assert client.is_pwned(pw_miss) is False

            assert client.is_hash_pwned(h_hit) is True
            assert client.is_hash_pwned(h_hit, threshold=3_861_494) is False
            assert client.is_hash_pwned(h_miss) is False

            with pytest.raises(ValueError, match="ntlm"):
                client.check_password(pw_hit, ntlm=True)

        client.close()  # idempotent
        with pytest.raises(ValueError):
            client.check_password(pw_hit)

        with pytest.raises(ValueError, match="SHA1 hashes.*NTLM mode"):
            OfflinePasswordsClient(compact_path, ntlm=True)

    def test_compact_ntlm_transparent_lookups(self, tmp_path: Path) -> None:
        pw_hit = "Password123!"
        pw_miss = "absent-ntlm-pw"
        h_hit = _ntlm_hex(pw_hit)
        text_dump = _write_dump(tmp_path / "ntlm.txt", [(h_hit, 150)])
        compact_path = tmp_path / "ntlm.pwned-bin"
        build_compact_index(text_dump, compact_path, allow_partial=True)

        with OfflinePasswordsClient(compact_path, ntlm=True, allow_partial=True) as client:
            assert client.format == "compact"
            assert client.is_directory is False
            assert client.ntlm is True
            assert client.check_password(pw_hit) == 150
            assert client.check_password(pw_miss) == 0
            assert client.check_hash(h_hit.lower()) == 150
            assert client.is_pwned(pw_hit, threshold=150) is True
            assert client.is_pwned(pw_hit, threshold=151) is False
            assert client.is_hash_pwned(h_hit) is True

        with pytest.raises(ValueError, match="NTLM hashes.*SHA1 mode"):
            OfflinePasswordsClient(compact_path, ntlm=False)

    def test_bloom_sha1_transparent_lookups_and_lifecycle(self, tmp_path: Path) -> None:
        pw_hit = "password"
        pw_miss = "definitely-not-in-tiny-bloom"
        h_hit = _sha1_hex(pw_hit)
        h_miss = _sha1_hex(pw_miss)
        text_dump = _write_dump(tmp_path / "sha1.txt", [(h_hit, 999)])
        bloom_path = tmp_path / "sha1.pwned-bloom"
        build_bloom_filter(text_dump, bloom_path, false_positive_rate=0.0001, allow_partial=True)

        with OfflinePasswordsClient(bloom_path, allow_partial=True) as client:
            checker: PasswordChecker = client
            assert client.format == "bloom"
            assert client.is_directory is False
            assert client.ntlm is False
            assert client.path == bloom_path

            assert checker.check_password(pw_hit) == 1
            assert checker.check_hash(h_hit.lower()) == 1
            assert client.check_password(pw_miss) == 0
            assert client.check_hash(h_miss) == 0

            assert client.is_pwned(pw_hit) is True
            assert client.is_pwned(pw_hit, threshold=2) is False
            assert client.is_pwned(pw_miss) is False
            assert client.is_hash_pwned(h_hit) is True
            assert client.is_hash_pwned(h_miss) is False

        client.close()  # idempotent
        with pytest.raises(ValueError):
            client.check_password(pw_hit)

        with pytest.raises(ValueError, match="SHA1 hashes.*NTLM mode"):
            OfflinePasswordsClient(bloom_path, ntlm=True)

    def test_bloom_ntlm_transparent_lookups(self, tmp_path: Path) -> None:
        pw_hit = "Password123!"
        pw_miss = "definitely-absent-ntlm"
        h_hit = _ntlm_hex(pw_hit)
        text_dump = _write_dump(tmp_path / "ntlm.txt", [(h_hit, 77)])
        bloom_path = tmp_path / "ntlm.pwned-bloom"
        build_bloom_filter(text_dump, bloom_path, false_positive_rate=0.0001, allow_partial=True)

        with OfflinePasswordsClient(bloom_path, ntlm=True, allow_partial=True) as client:
            assert client.format == "bloom"
            assert client.is_directory is False
            assert client.ntlm is True
            assert client.check_password(pw_hit) == 1
            assert client.check_password(pw_miss) == 0
            assert client.check_hash(h_hit.lower()) == 1
            assert client.is_pwned(pw_hit) is True
            assert client.is_hash_pwned(h_hit) is True

        with pytest.raises(ValueError, match="NTLM hashes.*SHA1 mode"):
            OfflinePasswordsClient(bloom_path, ntlm=False)


def test_mode_probe_and_lookup_share_one_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    digest = "A" * 40
    dump = _write_dump(tmp_path / "dump", [(digest, 7)])
    replacement = _write_dump(tmp_path / "replacement", [("B" * 32, 4)])
    original = Path.open
    opens = 0

    def racing_open(path: Path, *args: Any, **kwargs: Any) -> Any:
        nonlocal opens
        handle = original(path, *args, **kwargs)
        if path == dump:
            opens += 1
            # Format sniff, then mode probe. Windows refuses to rename over an open
            # file (WinError 5), so the race cannot happen there.
            if opens == 2 and os.name != "nt":
                replacement.replace(dump)
        return handle

    monkeypatch.setattr(Path, "open", racing_open)
    with OfflinePasswordsClient(dump) as client:
        assert client.check_hash(digest) == 7
    assert opens == 2  # The lookup reused the mode probe's handle.


@pytest.mark.parametrize(
    "bad_count",
    # The last one has more digits than int() converts by default.
    ["oops", "1_2", "+3", "-1", "9" * 5000],
    ids=["text", "underscore", "plus", "negative", "too-many-digits"],
)
def test_invalid_count_cannot_direct_binary_search(tmp_path: Path, bad_count: str) -> None:
    dump = tmp_path / "dump"
    dump.write_text("A" * 40 + ":1\n" + "F" * 40 + f":{bad_count}\n" + "B" * 40 + ":7\n")
    with OfflinePasswordsClient(dump) as client:
        assert client.check_hash("B" * 40) == 7


def test_binary_replacement_after_text_detection_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import pwned.offline as offline
    from pwned.offline_index import detect_offline_format

    dump = _write_dump(tmp_path / "dump", [("A" * 40, 7)])
    replacement = tmp_path / "replacement"
    build_bloom_filter(dump, replacement, allow_partial=True)

    def replace_after_detection(path: Path) -> str:
        result = detect_offline_format(path)
        replacement.replace(path)
        return result

    monkeypatch.setattr(offline, "detect_offline_format", replace_after_detection)
    with pytest.raises(OSError, match="format"), OfflinePasswordsClient(dump) as client:
        client.check_hash("A" * 40)


def test_simultaneous_text_lookups_do_not_share_seek_position(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    digest = "A" * 40
    dump = _write_dump(tmp_path / "dump", [(digest, 7)])
    reading = Event()
    other_done = Event()
    with OfflinePasswordsClient(dump) as client, ThreadPoolExecutor(max_workers=2) as pool:
        assert client._file is not None
        readline = client._file.readline

        def pause_first_read() -> bytes:
            if not reading.is_set():
                reading.set()
                # Give the second lookup a chance to consume the first lookup's row.
                other_done.wait(timeout=0.25)
            return readline()

        monkeypatch.setattr(client._file, "readline", pause_first_read)
        first = pool.submit(client.check_hash, digest)
        assert reading.wait(timeout=5)
        second = pool.submit(client.check_hash, digest)
        second.add_done_callback(lambda _: other_done.set())
        assert (first.result(), second.result()) == (7, 7)
