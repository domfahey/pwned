"""Idle timeout and connection limit of the ``pwned serve`` HTTP server."""

from __future__ import annotations

import socket
import socketserver
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from pwned import server as server_module
from pwned.server import PwnedRangeServer

_REQUEST = b"GET /healthz HTTP/1.0\r\n\r\n"
_WAIT = 5.0


@contextmanager
def _running_server() -> Iterator[PwnedRangeServer]:
    server = PwnedRangeServer(port=0)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        yield server
    finally:
        stopper = threading.Thread(target=server.shutdown, daemon=True)
        stopper.start()
        stopper.join(_WAIT)
        server.close()
        thread.join(_WAIT)
        assert not stopper.is_alive()
        assert not thread.is_alive()


@contextmanager
def _connection(server: PwnedRangeServer, data: bytes = b"") -> Iterator[socket.socket]:
    with socket.create_connection(server.server_address, timeout=_WAIT) as sock:
        if data:
            sock.sendall(data)
        yield sock


def _read_to_close(sock: socket.socket) -> bytes:
    """Return everything sent until the server closes; a client timeout means it did not."""
    received = b""
    try:
        while chunk := sock.recv(4096):
            received += chunk
    except ConnectionError:
        pass
    return received


def _wait_until_served(server: PwnedRangeServer) -> None:
    """Poll until a request is answered, which needs a free connection slot."""
    deadline = time.monotonic() + _WAIT
    while True:
        try:
            with _connection(server, _REQUEST) as sock:
                response = _read_to_close(sock)
        except ConnectionError:
            response = b""
        if response.startswith(b"HTTP/1.0 200"):
            return
        assert time.monotonic() < deadline, "no connection slot was released"
        time.sleep(0.01)


@pytest.mark.parametrize(
    "partial_request",
    [b"", b"GET /heal", b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n"],
    ids=["silent", "request-line", "headers"],
)
def test_idle_connection_is_closed_quietly(
    partial_request: bytes,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(server_module, "_IDLE_TIMEOUT_SECONDS", 0.2)
    with _running_server() as server, _connection(server, partial_request) as sock:
        assert _read_to_close(sock) == b""
    assert capfd.readouterr().err == ""


def test_response_write_timeout_is_quiet(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    class _StuckWriter:
        closed = False

        def write(self, data: bytes) -> int:
            raise TimeoutError("timed out")

        def flush(self) -> None:
            pass

        def close(self) -> None:
            pass

    def handle_healthz(handler: Any) -> None:
        handler.wfile = _StuckWriter()
        handler._send_response(200, b"ok")

    monkeypatch.setattr(server_module._RangeRequestHandler, "_handle_healthz", handle_healthz)
    with _running_server() as server, _connection(server, _REQUEST) as sock:
        assert _read_to_close(sock) == b""
    assert capfd.readouterr().err == ""


def test_connection_over_limit_is_closed_and_others_are_unaffected(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(server_module, "_MAX_CONNECTIONS", 2)
    with (
        _running_server() as server,
        _connection(server, _REQUEST[:8]) as first,
        _connection(server),
    ):
        # Connections are accepted in order, so both slots are taken before these arrive.
        for _ in range(3):
            with _connection(server) as refused:
                assert _read_to_close(refused) == b""
        first.sendall(_REQUEST[8:])
        assert _read_to_close(first).startswith(b"HTTP/1.0 200")
        _wait_until_served(server)
    assert capfd.readouterr().err == ""


def test_slot_is_released_after_each_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_module, "_MAX_CONNECTIONS", 1)
    with _running_server() as server:
        for _ in range(3):
            _wait_until_served(server)


def test_slot_is_released_after_client_disconnects(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_module, "_MAX_CONNECTIONS", 1)
    with _running_server() as server:
        with _connection(server, _REQUEST[:8]):
            pass
        _wait_until_served(server)


def test_slot_is_released_after_idle_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_module, "_MAX_CONNECTIONS", 1)
    monkeypatch.setattr(server_module, "_IDLE_TIMEOUT_SECONDS", 0.2)
    with _running_server() as server, _connection(server) as idle:
        assert _read_to_close(idle) == b""
        _wait_until_served(server)


def test_slot_is_released_after_handler_exception(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(server_module, "_MAX_CONNECTIONS", 1)
    handle_healthz = server_module._RangeRequestHandler._handle_healthz
    failures = [RuntimeError("handler failed")]

    def fail_once(handler: Any) -> None:
        if failures:
            raise failures.pop()
        handle_healthz(handler)

    monkeypatch.setattr(server_module._RangeRequestHandler, "_handle_healthz", fail_once)
    with _running_server() as server:
        with _connection(server, _REQUEST) as sock:
            assert _read_to_close(sock) == b""
        _wait_until_served(server)
    assert "handler failed" in capfd.readouterr().err


def test_slot_is_released_when_thread_start_fails(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(server_module, "_MAX_CONNECTIONS", 1)
    start = socketserver.ThreadingMixIn.process_request
    failures = [RuntimeError("can't start new thread")]

    def fail_once(httpd: Any, request: Any, client_address: Any) -> None:
        if failures:
            raise failures.pop()
        start(httpd, request, client_address)

    monkeypatch.setattr(socketserver.ThreadingMixIn, "process_request", fail_once)
    with _running_server() as server:
        with _connection(server) as sock:
            assert _read_to_close(sock) == b""
        _wait_until_served(server)
    assert "can't start new thread" in capfd.readouterr().err
