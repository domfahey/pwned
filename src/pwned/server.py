from __future__ import annotations

import hashlib
import os
import threading
import time
from contextlib import ExitStack
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, BinaryIO, Literal, Protocol, cast
from urllib.parse import parse_qs, urlsplit

import httpx

from pwned._parsers import _parse_range_response
from pwned.cache import ResponseCache
from pwned.client import REQUEST_TIMEOUT, HIBPError
from pwned.config import DEFAULT_USER_AGENT
from pwned.models import _HIBPBase
from pwned.offline import (
    _HEX_BYTES,
    OfflinePasswordsClient,
    _find_line_start,
    _read_directory_range,
    _valid_ordering_count,
)
from pwned.passwords import PwnedPasswordsClient, _validate_prefix

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
DEFAULT_CACHE_CONTROL = "public, max-age=3600"

_SHA1_SUFFIX_LEN = 35
_NTLM_SUFFIX_LEN = 27
_PADDING_MIN_LINES = 800
_PADDING_BUCKET_SPAN = 201  # 800..1000 inclusive
_IDLE_TIMEOUT_SECONDS = 30.0
_MAX_CONNECTIONS = 128

ServerBackendKind = Literal["offline", "proxy"]
ServerModeKind = Literal["sha1", "ntlm", "auto"]


class ServerHealth(_HIBPBase):
    """Health check payload returned by ``GET /healthz``."""

    status: Literal["ok"] = "ok"
    backend: ServerBackendKind
    mode: ServerModeKind
    uptime_seconds: float


class ServerMetrics:
    """Thread-safe counters and Prometheus exposition renderer for ``PwnedRangeServer``."""

    def __init__(self, *, started_at: float | None = None) -> None:
        self._lock = threading.Lock()
        self._started_at = time.monotonic() if started_at is None else started_at
        self._range_requests_total = 0
        self._range_padded_responses_total = 0
        self._range_errors_total = 0
        self._range_upstream_errors_total = 0

    @property
    def uptime_seconds(self) -> float:
        """Return server uptime in seconds since initialization."""
        return max(0.0, time.monotonic() - self._started_at)

    def record_request(self) -> None:
        """Increment total ``/range`` requests counter."""
        with self._lock:
            self._range_requests_total += 1

    def record_padded_response(self) -> None:
        """Increment total padded ``/range`` responses counter."""
        with self._lock:
            self._range_padded_responses_total += 1

    def record_error(self, *, upstream: bool = False) -> None:
        """Increment ``/range`` error counters."""
        with self._lock:
            self._range_errors_total += 1
            if upstream:
                self._range_upstream_errors_total += 1

    def snapshot(self) -> dict[str, int | float]:
        """Return a consistent point-in-time dictionary snapshot of all metrics."""
        with self._lock:
            return {
                "pwned_range_requests_total": self._range_requests_total,
                "pwned_range_padded_responses_total": self._range_padded_responses_total,
                "pwned_range_errors_total": self._range_errors_total,
                "pwned_range_upstream_errors_total": self._range_upstream_errors_total,
                "pwned_server_uptime_seconds": round(self.uptime_seconds, 6),
            }

    def render_prometheus(self) -> str:
        """Render metrics in Prometheus text exposition format (0.0.4)."""
        snap = self.snapshot()
        lines = [
            "# HELP pwned_range_requests_total Total number of /range requests received.",
            "# TYPE pwned_range_requests_total counter",
            f"pwned_range_requests_total {snap['pwned_range_requests_total']}",
            "# HELP pwned_range_padded_responses_total Total number of padded /range responses.",
            "# TYPE pwned_range_padded_responses_total counter",
            f"pwned_range_padded_responses_total {snap['pwned_range_padded_responses_total']}",
            "# HELP pwned_range_errors_total Total number of /range request errors.",
            "# TYPE pwned_range_errors_total counter",
            f"pwned_range_errors_total {snap['pwned_range_errors_total']}",
            "# HELP pwned_range_upstream_errors_total Total number of upstream HIBP proxy errors.",
            "# TYPE pwned_range_upstream_errors_total counter",
            f"pwned_range_upstream_errors_total {snap['pwned_range_upstream_errors_total']}",
            "# HELP pwned_server_uptime_seconds Server uptime in seconds.",
            "# TYPE pwned_server_uptime_seconds gauge",
            f"pwned_server_uptime_seconds {snap['pwned_server_uptime_seconds']}",
        ]
        return "\n".join(lines) + "\n"


def _check_offline_mode(*, configured_ntlm: bool, requested_ntlm: bool) -> None:
    if requested_ntlm != configured_ntlm:
        expected = "ntlm" if configured_ntlm else "sha1"
        requested = "ntlm" if requested_ntlm else "sha1"
        raise ValueError(
            f"Offline server is configured for {expected} mode; got mode={requested!r}"
        )


def _line_hash(raw_line: bytes, hash_len: int) -> bytes | None:
    """Return the uppercase hash that starts a dump line, or None if it is not a valid hash."""
    normalized = raw_line.partition(b":")[0].strip().upper()
    if len(normalized) != hash_len or not _HEX_BYTES.fullmatch(normalized):
        return None
    return normalized


def _record_hash(raw_line: bytes, hash_len: int) -> bytes | None:
    """Return the hash of a well-formed ``HASH:COUNT`` line, the only kind trusted for ordering."""
    raw_count = raw_line.partition(b":")[2].strip()
    if not _valid_ordering_count(raw_count):
        return None
    return _line_hash(raw_line, hash_len)


def _read_file_range(file_handle: BinaryIO, prefix: str, *, ntlm: bool) -> dict[str, int]:
    """Binary-search a sorted single-file HIBP dump and return all suffixes matching ``prefix``."""
    target = prefix.encode("ascii")
    hash_len = len(prefix) + (_NTLM_SUFFIX_LEN if ntlm else _SHA1_SUFFIX_LEN)
    file_size = os.fstat(file_handle.fileno()).st_size
    low = 0
    high = file_size

    while low < high:
        mid = (low + high) // 2
        line_start = _find_line_start(file_handle, mid)
        file_handle.seek(line_start)
        # A malformed or blank probe gives no ordering information. Scan to the next
        # usable row, keeping the original probe as the upper bound if needed.
        while file_handle.tell() < high and (raw_line := file_handle.readline()):
            record_hash = _record_hash(raw_line, hash_len)
            if record_hash is not None:
                break
        else:
            high = line_start
            continue
        if record_hash[:5] < target:
            low = file_handle.tell()
        else:
            high = line_start

    file_handle.seek(low)
    matching_lines: list[str] = []
    while raw_line := file_handle.readline():
        line_hash = _line_hash(raw_line, hash_len)
        if line_hash is None:
            continue
        if line_hash[:5] == target:
            line_text = raw_line.decode("utf-8", errors="ignore").strip()
            matching_lines.append(line_text[5:])
        elif _record_hash(raw_line, hash_len) is not None:
            break

    return _parse_range_response("\n".join(matching_lines))


def _pad_range(prefix: str, entries: dict[str, int], *, ntlm: bool) -> dict[str, int]:
    """Deterministically pad a range dict with zero-count suffixes to 800-1000 lines."""
    suffix_len = _NTLM_SUFFIX_LEN if ntlm else _SHA1_SUFFIX_LEN
    target_lines = _PADDING_MIN_LINES + (int(prefix, 16) % _PADDING_BUCKET_SPAN)
    padded = dict(entries)
    counter = 0
    while len(padded) < target_lines:
        candidate = (
            hashlib.sha256(f"{prefix}:{counter}".encode("ascii")).hexdigest()[:suffix_len].upper()
        )
        counter += 1
        padded.setdefault(candidate, 0)
    return padded


def _format_range_body(entries: dict[str, int]) -> bytes:
    """Format suffix -> count mapping as sorted HIBP CRLF range response bytes."""
    if not entries:
        return b""
    return "".join(f"{suffix}:{count}\r\n" for suffix, count in sorted(entries.items())).encode(
        "utf-8"
    )


def _parse_mode_query(query: str) -> bool:
    """Parse optional ``?mode=sha1|ntlm`` query parameter into a boolean NTLM flag."""
    params = parse_qs(query, keep_blank_values=True)
    mode_values = params.get("mode")
    if not mode_values:
        return False
    mode = mode_values[-1].strip().lower()
    if mode == "sha1":
        return False
    if mode == "ntlm":
        return True
    raise ValueError("Invalid mode parameter; expected 'sha1' or 'ntlm'")


class _MissingRangeError(OSError):
    """The offline data has no hashes for a range."""

    def __init__(self, prefix: str) -> None:
        super().__init__(f"No data for range {prefix}. The offline data is probably incomplete.")


class _RangeBackend(Protocol):
    backend_name: ServerBackendKind
    mode_name: ServerModeKind

    def get_range(self, prefix: str, *, ntlm: bool) -> dict[str, int]: ...
    def close(self) -> None: ...


class _OfflineDirectoryBackend:
    backend_name: ServerBackendKind = "offline"

    def __init__(self, validated: OfflinePasswordsClient) -> None:
        self._directory = validated._directory_path
        self._opened = validated._directory_stat
        self._ntlm = validated.ntlm
        self.mode_name: ServerModeKind = "ntlm" if self._ntlm else "sha1"

    def get_range(self, prefix: str, *, ntlm: bool) -> dict[str, int]:
        _check_offline_mode(configured_ntlm=self._ntlm, requested_ntlm=ntlm)
        return _read_directory_range(self._directory, self._opened, prefix, ntlm=ntlm)

    def close(self) -> None:
        return


class _OfflineFileBackend:
    backend_name: ServerBackendKind = "offline"

    def __init__(self, validated: OfflinePasswordsClient) -> None:
        self._ntlm = validated.ntlm
        self.mode_name: ServerModeKind = "ntlm" if self._ntlm else "sha1"
        if validated._file is None:
            raise ValueError("Unexpected offline dump format")
        self._file = validated._file
        self._lock = threading.Lock()

    def get_range(self, prefix: str, *, ntlm: bool) -> dict[str, int]:
        _check_offline_mode(configured_ntlm=self._ntlm, requested_ntlm=ntlm)
        with self._lock:
            return _read_file_range(self._file, prefix, ntlm=self._ntlm)

    def close(self) -> None:
        self._file.close()


class _OfflineCompactBackend:
    backend_name: ServerBackendKind = "offline"

    def __init__(self, validated: OfflinePasswordsClient) -> None:
        self._ntlm = validated.ntlm
        self.mode_name: ServerModeKind = "ntlm" if self._ntlm else "sha1"
        if validated._compact is None:
            raise ValueError("Unexpected offline dump format")
        self._reader = validated._compact

    def get_range(self, prefix: str, *, ntlm: bool) -> dict[str, int]:
        _check_offline_mode(configured_ntlm=self._ntlm, requested_ntlm=ntlm)
        return self._reader.get_range(prefix)

    def close(self) -> None:
        self._reader.close()


class _UpstreamProxyBackend:
    backend_name: ServerBackendKind = "proxy"
    mode_name: ServerModeKind = "auto"

    def __init__(
        self,
        *,
        user_agent: str,
        timeout: float,
        cache: ResponseCache | None,
        proxy: str | None,
        upstream_pad: bool,
        http_client: httpx.Client | None,
    ) -> None:
        self._client = PwnedPasswordsClient(
            user_agent=user_agent,
            timeout=timeout,
            proxy=proxy,
            client=http_client,
            cache=cache,
        )
        self._upstream_pad = upstream_pad

    def get_range(self, prefix: str, *, ntlm: bool) -> dict[str, int]:
        return self._client.get_password_range(
            prefix,
            ntlm=ntlm,
            pad=self._upstream_pad,
        )

    def close(self) -> None:
        self._client.close()


class _RangeRequestHandler(BaseHTTPRequestHandler):
    server_version = "pwned-range-server"
    sys_version = ""

    @property
    def _range_server(self) -> PwnedRangeServer:
        return cast(_RangeThreadingHTTPServer, self.server).range_server

    def setup(self) -> None:
        super().setup()
        # The stdlib handler closes the connection when a read or write times out.
        self.connection.settimeout(_IDLE_TIMEOUT_SECONDS)

    def log_message(self, format: str, *args: object) -> None:
        if self._range_server.access_log:
            super().log_message(format, *args)

    def _send_response(
        self,
        status: HTTPStatus,
        body: bytes,
        *,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
        send_body: bool = True,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        if send_body and body:
            self.wfile.write(body)

    def _handle_healthz(self) -> None:
        payload = self._range_server.health().model_dump_json().encode("utf-8")
        self._send_response(
            HTTPStatus.OK,
            payload,
            content_type="application/json",
        )

    def _handle_metrics(self) -> None:
        range_server = self._range_server
        if not range_server.enable_metrics:
            self._send_response(HTTPStatus.NOT_FOUND, b"Not Found\n")
            return
        body = range_server.metrics.render_prometheus().encode("utf-8")
        self._send_response(
            HTTPStatus.OK,
            body,
            content_type="text/plain; version=0.0.4; charset=utf-8",
        )

    def _handle_range(self, raw_prefix: str, query: str) -> None:
        range_server = self._range_server
        range_server.metrics.record_request()
        try:
            prefix = _validate_prefix(raw_prefix)
            req_ntlm = _parse_mode_query(query)
            entries = range_server.lookup_range(prefix, ntlm=req_ntlm)
        except ValueError as exc:
            range_server.metrics.record_error()
            self._send_response(HTTPStatus.BAD_REQUEST, f"{exc}\n".encode())
            return
        except OSError as exc:
            range_server.metrics.record_error()
            # Other errors can name local files.
            message = str(exc) if isinstance(exc, _MissingRangeError) else "Service Unavailable"
            self._send_response(HTTPStatus.SERVICE_UNAVAILABLE, f"{message}\n".encode())
            return
        except HIBPError:
            range_server.metrics.record_error(upstream=True)
            self._send_response(
                HTTPStatus.BAD_GATEWAY,
                b"Bad Gateway: upstream HIBP range request failed\n",
            )
            return

        pad = self.headers.get("Add-Padding", "").strip().lower() == "true"
        headers: dict[str, str] = {"Cache-Control": DEFAULT_CACHE_CONTROL}
        if pad:
            entries = _pad_range(prefix, entries, ntlm=req_ntlm)
            headers["Add-Padding"] = "true"
            range_server.metrics.record_padded_response()

        body = _format_range_body(entries)
        self._send_response(HTTPStatus.OK, body, extra_headers=headers)

    def _handle_method_not_allowed(self) -> None:
        self._send_response(
            HTTPStatus.METHOD_NOT_ALLOWED,
            b"Method Not Allowed\n",
            extra_headers={"Allow": "GET"},
            send_body=self.command != "HEAD",
        )

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == "/healthz":
            self._handle_healthz()
            return
        if path == "/metrics":
            self._handle_metrics()
            return
        if path.startswith("/range/"):
            raw_prefix = path.removeprefix("/range/")
            if raw_prefix and "/" not in raw_prefix:
                self._handle_range(raw_prefix, parsed.query)
                return
        self._send_response(HTTPStatus.NOT_FOUND, b"Not Found\n")

    do_POST = _handle_method_not_allowed  # noqa: N815
    do_PUT = _handle_method_not_allowed  # noqa: N815
    do_DELETE = _handle_method_not_allowed  # noqa: N815
    do_PATCH = _handle_method_not_allowed  # noqa: N815
    do_OPTIONS = _handle_method_not_allowed  # noqa: N815
    do_HEAD = _handle_method_not_allowed  # noqa: N815


class _RangeThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = _MAX_CONNECTIONS  # The default of 5 delays or drops short bursts.

    def __init__(
        self,
        server_address: tuple[str, int],
        range_server: PwnedRangeServer,
    ) -> None:
        self.range_server = range_server
        self._slots = threading.BoundedSemaphore(_MAX_CONNECTIONS)
        super().__init__(server_address, _RangeRequestHandler)

    def process_request(self, request: Any, client_address: Any) -> None:
        # Never wait for a slot: this runs in the accept loop, which shutdown() needs.
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()  # No thread started, so nothing else will release it.
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class PwnedRangeServer:
    """Self-hosted HIBP k-anonymity range HTTP server and caching proxy.

    Serves ``GET /range/<prefix>`` compatible with ``api.pwnedpasswords.com`` from either:
    - An offline HIBP dump (single sorted file, per-prefix range directory, or compact binary
      index), or
    - An upstream caching proxy backed by ``PwnedPasswordsClient``.

    Every range of the full dump has hashes, so an offline range without any is an error: the
    data is incomplete, and an empty answer would mean "not breached". Set ``allow_partial`` to
    serve a partial dump on purpose.
    """

    def __init__(
        self,
        *,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        offline_db: str | os.PathLike[str] | None = None,
        ntlm: bool = False,
        user_agent: str = DEFAULT_USER_AGENT,
        timeout: float = REQUEST_TIMEOUT,
        cache: ResponseCache | None = None,
        proxy: str | None = None,
        upstream_pad: bool = True,
        http_client: httpx.Client | None = None,
        enable_metrics: bool = True,
        access_log: bool = False,
        allow_partial: bool = False,
    ) -> None:
        self._enable_metrics = enable_metrics
        self._access_log = access_log
        self._require_data = offline_db is not None and not allow_partial
        self._metrics = ServerMetrics()

        self._backend: _RangeBackend
        with ExitStack() as cleanup:
            validated = None
            if offline_db is not None:
                # lookup_range() checks each range, so partial data must not fail here.
                validated = cleanup.enter_context(
                    OfflinePasswordsClient(offline_db, ntlm=ntlm, allow_partial=True)
                )
                if validated.format == "bloom":
                    raise ValueError(
                        "Bloom filters cannot serve /range/<prefix> suffix lists; "
                        "use a text dump, per-prefix directory, or compact binary index."
                    )

            self._httpd = _RangeThreadingHTTPServer((host, port), self)
            cleanup.callback(self._httpd.server_close)
            # Keep the validated handles even if the dump is replaced during startup.
            if validated is not None:
                if validated.format == "directory":
                    self._backend = _OfflineDirectoryBackend(validated)
                elif validated.format == "compact":
                    self._backend = _OfflineCompactBackend(validated)
                else:
                    self._backend = _OfflineFileBackend(validated)
            else:
                self._backend = _UpstreamProxyBackend(
                    user_agent=user_agent,
                    timeout=timeout,
                    cache=cache,
                    proxy=proxy,
                    upstream_pad=upstream_pad,
                    http_client=http_client,
                )
            cleanup.pop_all()  # close() now owns the listener and backend.

    @property
    def server_address(self) -> tuple[str, int]:
        """Return the bound ``(host, port)`` tuple."""
        addr = self._httpd.server_address
        return str(addr[0]), int(addr[1])

    @property
    def url(self) -> str:
        """Return the base HTTP URL for this server."""
        host, port = self.server_address
        return f"http://{host}:{port}"

    @property
    def metrics(self) -> ServerMetrics:
        """Return the server's thread-safe metrics collector."""
        return self._metrics

    @property
    def backend(self) -> ServerBackendKind:
        """Return ``'offline'`` or ``'proxy'``."""
        return self._backend.backend_name

    @property
    def mode(self) -> ServerModeKind:
        """Return ``'sha1'``, ``'ntlm'``, or ``'auto'``."""
        return self._backend.mode_name

    @property
    def enable_metrics(self) -> bool:
        """Return whether ``GET /metrics`` is enabled."""
        return self._enable_metrics

    @property
    def access_log(self) -> bool:
        """Return whether HTTP request access logging to stderr is enabled."""
        return self._access_log

    def health(self) -> ServerHealth:
        """Return the current health snapshot model."""
        return ServerHealth(
            backend=self.backend,
            mode=self.mode,
            uptime_seconds=round(self._metrics.uptime_seconds, 6),
        )

    def lookup_range(self, prefix: str, *, ntlm: bool = False) -> dict[str, int]:
        """Return compromised hash suffixes and counts for a 5-char hex prefix.

        Raises ``OSError`` if offline data has no hashes for it, unless ``allow_partial`` is set.
        """
        normalized_prefix = _validate_prefix(prefix)
        entries = self._backend.get_range(normalized_prefix, ntlm=ntlm)
        if self._require_data and not any(entries.values()):
            raise _MissingRangeError(normalized_prefix)
        return entries

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        """Start serving HTTP requests until ``shutdown()`` is called."""
        self._httpd.serve_forever(poll_interval=poll_interval)

    def shutdown(self) -> None:
        """Stop the ``serve_forever()`` loop."""
        self._httpd.shutdown()

    def close(self) -> None:
        """Close the listening socket and any underlying backend resources."""
        self._httpd.server_close()
        self._backend.close()

    def __enter__(self) -> PwnedRangeServer:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def create_range_server(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    offline_db: str | os.PathLike[str] | None = None,
    ntlm: bool = False,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = REQUEST_TIMEOUT,
    cache: ResponseCache | None = None,
    proxy: str | None = None,
    upstream_pad: bool = True,
    http_client: httpx.Client | None = None,
    enable_metrics: bool = True,
    access_log: bool = False,
    allow_partial: bool = False,
) -> PwnedRangeServer:
    """Create and return a configured ``PwnedRangeServer`` instance."""
    return PwnedRangeServer(
        host=host,
        port=port,
        offline_db=offline_db,
        ntlm=ntlm,
        user_agent=user_agent,
        timeout=timeout,
        cache=cache,
        proxy=proxy,
        upstream_pad=upstream_pad,
        http_client=http_client,
        enable_metrics=enable_metrics,
        access_log=access_log,
        allow_partial=allow_partial,
    )
