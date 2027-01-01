"""Behavior of ``pwned serve`` that a deployment depends on."""

from __future__ import annotations

import hashlib
import os
import signal
import socket
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner

from pwned import HIBPError, PwnedPasswordsClient, PwnedRangeServer, build_compact_index
from pwned.cli import cli

DIGEST = hashlib.sha1(b"password").hexdigest().upper()
PREFIX, SUFFIX = DIGEST[:5], DIGEST[5:]


@contextmanager
def _running(server: PwnedRangeServer) -> Iterator[PwnedRangeServer]:
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
    with server:
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@pytest.fixture(params=["directory", "text", "compact"])
def incomplete_db(request: pytest.FixtureRequest, tmp_path: Path) -> Path:
    """Offline data that has only the range of ``password``."""
    directory = tmp_path / "ranges"
    directory.mkdir()
    (directory / f"{PREFIX}.txt").write_text(f"{SUFFIX}:7\n", encoding="ascii")
    if request.param == "directory":
        return directory
    if request.param == "compact":
        build_compact_index(directory, tmp_path / "ranges.pwnb", allow_partial=True)
        return tmp_path / "ranges.pwnb"
    text = tmp_path / "ranges.txt"
    text.write_text(f"{DIGEST}:7\n", encoding="ascii")
    return text


def test_a_range_without_data_is_an_error(incomplete_db: Path) -> None:
    with _running(PwnedRangeServer(port=0, offline_db=incomplete_db)) as server:
        assert httpx.get(f"{server.url}/range/{PREFIX}").text == f"{SUFFIX}:7\r\n"
        # Padding must not hide that the range is empty.
        for headers in ({}, {"Add-Padding": "true"}):
            response = httpx.get(f"{server.url}/range/00000", headers=headers)
            assert response.status_code == 503
            assert "incomplete" in response.text
        assert server.metrics.snapshot()["pwned_range_errors_total"] == 2
        with pytest.raises(OSError, match="No data for range 00000"):
            server.lookup_range("00000")


def test_a_client_does_not_report_a_missing_range_as_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("pwned.passwords._sleep", lambda _: None)
    with (
        _running(PwnedRangeServer(port=0, offline_db=tmp_path)) as server,
        PwnedPasswordsClient(base_url=server.url) as client,
        pytest.raises(HIBPError, match="HTTP 503"),
    ):
        client.check_password("password")


def test_a_range_of_padding_has_no_data(tmp_path: Path) -> None:
    (tmp_path / "00000.txt").write_text(f"{'0' * 35}:0\n", encoding="ascii")
    with (
        PwnedRangeServer(port=0, offline_db=tmp_path) as server,
        pytest.raises(OSError, match="No data for range 00000"),
    ):
        server.lookup_range("00000")


def test_partial_data_can_be_allowed(incomplete_db: Path) -> None:
    server = PwnedRangeServer(port=0, offline_db=incomplete_db, allow_partial=True)
    with _running(server):
        response = httpx.get(f"{server.url}/range/00000")
        assert (response.status_code, response.text) == (200, "")


def test_allow_partial_option(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allowed: list[bool] = []

    def serve_forever(server: PwnedRangeServer) -> None:
        try:
            server.lookup_range("00000")
            allowed.append(True)
        except OSError:
            allowed.append(False)

    monkeypatch.setattr(PwnedRangeServer, "serve_forever", serve_forever)
    command = ["serve", "--port", "0", "--offline-db", str(tmp_path)]
    for options in ([], ["--allow-partial"]):
        assert CliRunner().invoke(cli, [*command, *options]).exit_code == 0
    assert allowed == [False, True]


def test_many_connections_can_wait_to_be_accepted() -> None:
    # Nothing accepts connections here, so they all wait in the operating system's queue.
    with PwnedRangeServer(port=0) as server, ExitStack() as connections:
        for _ in range(60):
            connections.enter_context(socket.create_connection(server.server_address, timeout=2))


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no SIGTERM to handle")
def test_sigterm_stops_the_server_cleanly(tmp_path: Path) -> None:
    environment = {**os.environ, "HOME": str(tmp_path), "PYTHONPATH": os.pathsep.join(sys.path)}
    process = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", "from pwned.cli import cli; cli()", "serve", "--port", "0"],
        cwd=tmp_path,
        env=environment,
        stderr=subprocess.PIPE,
        text=True,
    )
    with process:
        assert process.stderr is not None
        try:
            assert "Serving" in process.stderr.readline()
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=10) == 0
            assert process.stderr.read() == ""
        finally:
            process.kill()
