"""Building, opening and inspecting offline data that has ranges missing."""

from __future__ import annotations

import asyncio
import json
import struct
from pathlib import Path
from typing import Any

import httpx
import pytest
from click.testing import CliRunner

from pwned import (
    BloomFilterReader,
    CompactIndexReader,
    OfflinePasswordsClient,
    build_bloom_filter,
    build_compact_index,
    download_offline_db,
    run_doctor,
)
from pwned.cli import cli
from pwned.offline_index import PREFIX_COUNT

RANGE_COUNT_OFFSET = 24
MISSING_TWO_LEFT = "1,048,574 of 1,048,576"


def _hash(prefix: int) -> str:
    return f"{prefix:05X}{'8' * 35}"


@pytest.fixture(scope="module")
def complete(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Data with one hash in each of the 1,048,576 ranges, built without ``allow_partial``."""
    root = tmp_path_factory.mktemp("complete")
    paths = {name: root / name for name in ("text", "compact", "bloom")}
    paths["text"].write_text("".join(f"{_hash(i)}:1\n" for i in range(PREFIX_COUNT)))
    stats = build_compact_index(paths["text"], paths["compact"])
    assert stats.range_count == PREFIX_COUNT
    # A high false-positive rate needs only one hash function, which keeps this fast.
    bloom = build_bloom_filter(paths["compact"], paths["bloom"], false_positive_rate=0.5)
    assert bloom.range_count == PREFIX_COUNT
    return paths


@pytest.fixture(params=["directory", "text"])
def partial(request: pytest.FixtureRequest, tmp_path: Path) -> Path:
    """Two ranges of data."""
    return _partial_source(tmp_path, str(request.param))


def _partial_source(root: Path, kind: str) -> Path:
    path = root / f"partial-{kind}"
    if kind == "text":
        path.write_text(f"{_hash(0)}:1\n{_hash(1)}:1\n")
    else:
        path.mkdir()
        for prefix in range(2):
            (path / f"{prefix:05X}.txt").write_text(f"{_hash(prefix)[5:]}:1\n")
    return path


def test_complete_data_is_accepted_everywhere(complete: dict[str, Path]) -> None:
    with CompactIndexReader(complete["compact"]) as index:
        assert index.range_count == PREFIX_COUNT
    with BloomFilterReader(complete["bloom"]) as bloom:
        assert bloom.range_count == PREFIX_COUNT
    for kind in ("compact", "bloom"):
        with OfflinePasswordsClient(complete[kind]) as client:
            assert client.check_hash(_hash(0x12345)) == 1
        [check] = [
            check
            for check in run_doctor(offline_db=complete[kind], check_network=False).checks
            if check.name == "offline_db"
        ]
        assert check.status == "ok"
        assert "no hashes" not in check.detail


def test_one_missing_range_is_enough(complete: dict[str, Path], tmp_path: Path) -> None:
    source = tmp_path / "text"
    source.write_text("".join(f"{_hash(i)}:1\n" for i in range(PREFIX_COUNT) if i != 0x12345))
    with pytest.raises(OSError, match="1 of 1,048,576"):
        build_compact_index(source, tmp_path / "index")
    assert sorted(path.name for path in tmp_path.iterdir()) == ["text"]


def test_builders_refuse_partial_sources(partial: Path, tmp_path: Path) -> None:
    output = tmp_path / "output"
    output.write_text("the previous index")
    for build in (build_compact_index, build_bloom_filter):
        with pytest.raises(OSError, match=MISSING_TWO_LEFT):
            build(partial, output, overwrite=True)
    assert output.read_text() == "the previous index"
    assert sorted(tmp_path.iterdir()) == sorted([partial, output])


def test_a_partial_directory_is_refused_before_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _partial_source(tmp_path, "directory")

    def read(*_: object, **__: object) -> None:
        raise AssertionError("read the source")

    monkeypatch.setattr("pwned.offline_index._iter_directory_records", read)
    for build in (build_compact_index, build_bloom_filter):
        with pytest.raises(OSError, match=MISSING_TWO_LEFT):
            build(source, tmp_path / "output")


def test_range_files_without_hashes_count_as_missing(tmp_path: Path) -> None:
    source = _partial_source(tmp_path, "directory")
    (source / "00001.txt").write_text(f"{'0' * 35}:0\n")
    for build in (build_compact_index, build_bloom_filter):
        stats = build(source, tmp_path / build.__name__, allow_partial=True)
        assert stats.range_count == 1


def test_a_partial_index_is_refused_as_a_bloom_source(partial: Path, tmp_path: Path) -> None:
    index = tmp_path / "index"
    assert build_compact_index(partial, index, allow_partial=True).range_count == 2
    with pytest.raises(OSError, match=MISSING_TWO_LEFT):
        build_bloom_filter(index, tmp_path / "bloom")
    assert build_bloom_filter(index, tmp_path / "bloom", allow_partial=True).range_count == 2


def _partial_bloom(root: Path) -> Path:
    path = root / "partial.bloom"
    build_bloom_filter(_partial_source(root, "text"), path, allow_partial=True)
    return path


def test_opening_a_partial_bloom_filter(tmp_path: Path) -> None:
    path = _partial_bloom(tmp_path)
    with BloomFilterReader(path) as reader:
        assert reader.range_count == 2
    with pytest.raises(OSError, match=MISSING_TWO_LEFT):
        OfflinePasswordsClient(path)
    with OfflinePasswordsClient(path, allow_partial=True) as client:
        assert client.check_hash(_hash(0)) == 1


def test_a_refused_bloom_filter_is_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    closed: list[Path] = []
    close = BloomFilterReader.close

    def record(reader: BloomFilterReader) -> None:
        closed.append(reader.path)
        close(reader)

    monkeypatch.setattr(BloomFilterReader, "close", record)
    path = _partial_bloom(tmp_path)
    with pytest.raises(OSError, match="no hashes"):
        OfflinePasswordsClient(path)
    assert closed == [path]


def test_bloom_filters_from_earlier_versions_still_open(tmp_path: Path) -> None:
    path = _partial_bloom(tmp_path)
    raw = bytearray(path.read_bytes())
    struct.pack_into("<Q", raw, RANGE_COUNT_OFFSET, 0)
    path.write_bytes(raw)
    with BloomFilterReader(path) as reader:
        assert reader.range_count is None
    with OfflinePasswordsClient(path) as client:
        assert client.check_hash(_hash(0)) == 1
    check = _doctor_check(path)
    assert check["status"] == "warn"
    assert "Rebuild" in check["detail"]


def test_an_empty_bloom_filter_covers_no_ranges(tmp_path: Path) -> None:
    (tmp_path / "text").touch()
    path = tmp_path / "bloom"
    build_bloom_filter(tmp_path / "text", path, allow_partial=True)
    with BloomFilterReader(path) as reader:
        assert reader.range_count == 0
    with pytest.raises(OSError, match="no hashes"):
        OfflinePasswordsClient(path)


@pytest.mark.parametrize(("items", "ranges"), [(2, 3), (1 << 32, PREFIX_COUNT + 1)])
def test_an_impossible_range_count_is_corrupt(tmp_path: Path, items: int, ranges: int) -> None:
    """Two hashes cannot cover three ranges, and there are no more than 1,048,576."""
    path = _partial_bloom(tmp_path)
    raw = bytearray(path.read_bytes())
    struct.pack_into("<QQ", raw, RANGE_COUNT_OFFSET - 8, items, ranges)
    path.write_bytes(raw)
    with pytest.raises(ValueError, match="range count"):
        BloomFilterReader(path)


def _doctor_check(path: Path) -> dict[str, Any]:
    report = run_doctor(offline_db=path, check_network=False)
    assert report.healthy
    [check] = [check for check in report.checks if check.name == "offline_db"]
    return check.model_dump()


def test_doctor_counts_missing_ranges(tmp_path: Path) -> None:
    directory = _partial_source(tmp_path, "directory")
    build_compact_index(directory, tmp_path / "index", allow_partial=True)
    for path in (directory, tmp_path / "index", _partial_bloom(tmp_path)):
        check = _doctor_check(path)
        assert check["status"] == "warn"
        assert MISSING_TWO_LEFT in check["detail"]
    # An emptied file is as bad as a missing one.
    (directory / "00001.txt").write_text("")
    assert "1,048,575 of 1,048,576" in _doctor_check(directory)["detail"]


@pytest.mark.parametrize("command", ["compact", "build-bloom"])
def test_build_commands(cli_runner: CliRunner, partial: Path, tmp_path: Path, command: str) -> None:
    arguments = ["--json", "offline", command, str(partial), str(tmp_path / "output")]
    result = cli_runner.invoke(cli, arguments)
    assert result.exit_code == 7
    assert MISSING_TWO_LEFT in result.stderr
    assert "--allow-partial" in result.stderr

    result = cli_runner.invoke(cli, [*arguments, "--allow-partial"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["range_count"] == 2


def test_password_command_refuses_a_partial_bloom_filter(
    cli_runner: CliRunner, tmp_path: Path
) -> None:
    command = ["password", "unlisted", "--offline-db", str(_partial_bloom(tmp_path))]
    result = cli_runner.invoke(cli, command)
    assert (result.exit_code, result.stdout) == (7, "")
    assert MISSING_TWO_LEFT in result.stderr
    assert cli_runner.invoke(cli, [*command, "--allow-partial"]).exit_code == 0


@pytest.mark.parametrize("directory", [True, False])
def test_downloading_again_repairs_an_emptied_range(tmp_path: Path, directory: bool) -> None:
    requests: list[tuple[str, bool]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        conditional = "If-None-Match" in request.headers
        requests.append((request.url.path[-5:], conditional))
        if conditional:
            return httpx.Response(304)
        return httpx.Response(200, text=f"{'8' * 35}:1", headers={"ETag": '"tag"'})

    output = tmp_path / "data"

    async def download() -> None:
        transport = httpx.MockTransport(respond)
        async with httpx.AsyncClient(transport=transport, base_url="https://test") as client:
            await download_offline_db(
                output,
                directory=directory,
                end_prefix=3,
                etag_cache_path=tmp_path / "etags.json",
                client=client,
            )

    asyncio.run(download())
    shards = output if directory else tmp_path / ".data.part" / "00"
    (shards / "00001.txt").write_text("")
    requests.clear()
    asyncio.run(download())
    assert sorted(requests) == [("00000", True), ("00001", False), ("00002", True)]
    with OfflinePasswordsClient(output) as client:
        assert client.check_hash(_hash(1)) == 1
