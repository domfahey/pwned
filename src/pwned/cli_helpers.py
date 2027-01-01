from __future__ import annotations

import contextlib
import errno
import os
import re
import sqlite3
import sys
import tempfile
from collections.abc import Callable
from enum import IntEnum
from functools import wraps
from pathlib import Path
from typing import Any

import click
from pydantic import ValidationError

from pwned._publication import try_exclusive_rename
from pwned.baseline import BaselineError, save_baseline
from pwned.cache import ResponseCache
from pwned.client import (
    BadRequestError,
    ForbiddenError,
    HIBPError,
    NotFoundError,
    RateLimitError,
    UnauthorizedError,
)
from pwned.config import CredentialError
from pwned.formatting import OutputFormat, format_output, should_use_color


class ExitCode(IntEnum):
    """Semantic CLI exit codes mirroring the official Have I Been Pwned CLI."""

    OK = 0
    ERROR = 1
    INVALID_USAGE = 2
    AUTH_ERROR = 3
    FORBIDDEN = 4
    RATE_LIMITED = 5
    NETWORK_ERROR = 6
    FILE_OR_STORE_ERROR = 7
    FINDINGS = 8
    NOT_FOUND = 9
    CANCELLED = 130


# Range files and the index in a per-prefix dump directory, in lowercase.
_DUMP_FILE_RE = re.compile(r"[0-9a-f]{5}\.txt|\.pwned-index\.json")

WEBHOOK_URL_ENVVAR = "PWNED_NOTIFY_WEBHOOK"


def _drop_blank_env(ctx: click.Context, param: click.Parameter, value: str | None) -> str | None:
    # A blank variable means unset. A blank flag is still passed on and rejected.
    source = ctx.get_parameter_source(str(param.name))
    if source is click.core.ParameterSource.ENVIRONMENT and not (value or "").strip():
        return None
    return value


def webhook_url_option[F: Callable[..., Any]](help_text: str) -> Callable[[F], F]:
    """Declare --notify-webhook. The URL is a credential, so it can also come from the env."""
    return click.option(
        "--notify-webhook",
        default=None,
        envvar=WEBHOOK_URL_ENVVAR,
        callback=_drop_blank_env,
        help=help_text,
    )


allow_partial_option = click.option(
    "--allow-partial",
    is_flag=True,
    help="Treat ranges missing from --offline-db as not breached, instead of as an error.",
)


class FileOrStoreError(click.ClickException):
    """Click exception for local file, config, vault, or credential-store failures."""

    exit_code = int(ExitCode.FILE_OR_STORE_ERROR)


def read_stdin_line() -> str:
    try:
        line = sys.stdin.readline()
        # A shell pipe can pass undecodable bytes through as surrogate escapes.
        if not line.isascii():
            line.encode("utf-8")
        return line
    except UnicodeError:
        raise FileOrStoreError("Invalid text encoding on stdin.") from None


def _check_error_code(error: HIBPError) -> ExitCode:
    if isinstance(error, BadRequestError):
        return ExitCode.INVALID_USAGE
    if isinstance(error, UnauthorizedError):
        return ExitCode.AUTH_ERROR
    if isinstance(error, ForbiddenError):
        return ExitCode.FORBIDDEN
    if isinstance(error, RateLimitError):
        return ExitCode.RATE_LIMITED
    return ExitCode.NETWORK_ERROR


def error_category(error: BaseException) -> str:
    """Name the kind of failure without its message, which can hold paths or account names."""
    if isinstance(error, (KeyboardInterrupt, click.Abort)):
        return ExitCode.CANCELLED.name.lower()
    if isinstance(error, HIBPError):
        return _check_error_code(error).name.lower()
    if isinstance(error, click.ClickException):
        return ExitCode(error.exit_code).name.lower()
    if isinstance(error, OSError):
        return ExitCode.FILE_OR_STORE_ERROR.name.lower()
    return ExitCode.ERROR.name.lower()


class CheckFailures:
    """Collect a batch exit status without retaining exceptions or input data."""

    def __init__(self) -> None:
        self._code = ExitCode.OK
        self._invalid_input = False

    def __call__(self, error: HIBPError | ValueError) -> None:
        if isinstance(error, ValueError):
            self._invalid_input = True
            return
        # Prefer specific request failures (2-5) over generic network failures (6).
        code = _check_error_code(error)
        if not self._code or code < self._code:
            self._code = code

    def finish(self, *, findings: bool) -> None:
        if self._code:
            sys.exit(int(self._code))
        # Preserve the findings exit when only some local hash inputs were invalid.
        if findings:
            sys.exit(int(ExitCode.FINDINGS))
        if self._invalid_input:
            sys.exit(int(ExitCode.INVALID_USAGE))


def handle_errors[**P, R](f: Callable[P, R]) -> Callable[P, R]:
    @wraps(f)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return f(*args, **kwargs)
        except (KeyboardInterrupt, click.Abort):
            click.echo("Cancelled.", err=True)
            sys.exit(int(ExitCode.CANCELLED))
        except NotFoundError as e:
            detail = str(e)
            msg = "Not found." if detail in ("", "Not found") else f"Not found: {detail}"
            click.echo(msg, err=True)
            sys.exit(int(ExitCode.NOT_FOUND))
        except UnauthorizedError as e:
            detail = str(e) or "Invalid or missing API key"
            suffix = "" if detail.endswith(".") else "."
            click.echo(f"Error: {detail}{suffix}", err=True)
            sys.exit(int(ExitCode.AUTH_ERROR))
        except CredentialError as e:
            click.echo(f"Error: {e}", err=True)
            sys.exit(int(ExitCode.INVALID_USAGE))
        except HIBPError as e:
            click.echo(f"Error: {e}", err=True)
            sys.exit(int(_check_error_code(e)))
        except BrokenPipeError:
            raise
        except (OSError, BaselineError, sqlite3.Error) as e:
            click.echo(f"Error: {e}", err=True)
            sys.exit(int(ExitCode.FILE_OR_STORE_ERROR))
        except ValidationError as e:
            click.echo(f"Error: API response did not match expected schema: {e}", err=True)
            sys.exit(int(ExitCode.ERROR))

    return wrapper


def require_api_key(ctx: click.Context) -> str:
    api_key: str | None = ctx.obj["settings"].get_api_key()
    if not api_key:
        raise UnauthorizedError("Invalid or missing API key")
    return api_key


def get_output_format(ctx: click.Context) -> OutputFormat:
    fmt: OutputFormat = ctx.obj.get("fmt", "json" if ctx.obj.get("use_json") else "text")
    return fmt


def _publish_new_output(source: Path, path: Path, payload: str) -> None:
    if os.name == "nt":
        os.rename(source, path)
        return
    try:
        os.link(source, path)
        return
    except OSError as exc:
        if exc.errno not in {errno.EPERM, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP}:
            raise
    if try_exclusive_rename(source, path):
        return

    # A plain rename could overwrite a concurrent writer. Keep the exclusive
    # descriptor instead, even though readers can see the write in progress.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    created = None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            created = os.fstat(fd)
            handle.write(payload)
    except BaseException:
        with contextlib.suppress(OSError):
            if created is not None and os.path.samestat(created, path.lstat()):
                path.unlink()
        raise


def write_output_file(path: Path, content: str, *, force: bool = False) -> None:
    """Write UTF-8 text to *path*, refusing to clobber unless *force* is set."""
    if path.is_dir():
        raise FileOrStoreError(f"Output path is a directory: {path}")
    if not path.parent.exists():
        raise FileOrStoreError(f"Output directory does not exist: {path.parent}")
    if path.exists() and not force:
        raise FileOrStoreError(f"Output file already exists: {path} (use --force to overwrite)")
    payload = f"{content}\n" if content and not content.endswith("\n") else content
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".pwned-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        if force:
            os.replace(tmp_name, path)
            return
        try:
            _publish_new_output(Path(tmp_name), path, payload)
        except FileExistsError as exc:
            raise FileOrStoreError(
                f"Output file already exists: {path} (use --force to overwrite)"
            ) from exc
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)


def check_output_path(ctx: click.Context, target: Path | None) -> None:
    """Reject a report destination that would replace another command artifact."""
    report: Path | None = ctx.obj.get("outfile")
    if report is None or target is None:
        return
    if report.resolve() == target.resolve() or (
        report.exists() and target.exists() and report.samefile(target)
    ):
        raise click.UsageError(f"--outfile conflicts with {target}.")


def save_new_baseline(ctx: click.Context, path: Path | None, current: Any) -> None:
    """Save --save-baseline. Call it after the report and any alert are delivered.

    A saved exposure is never reported as new again, so saving first would lose the alert when
    delivery fails.
    """
    if path is not None:
        check_output_path(ctx, path)
        save_baseline(path, current)


def check_output_directory(
    ctx: click.Context, directory: Path | None, protected: re.Pattern[str]
) -> None:
    """Reject a report destination in *directory* whose lowercase name is *protected*."""
    report: Path | None = ctx.obj.get("outfile")
    if report is None or directory is None or not protected.fullmatch(report.name.lower()):
        return
    parent = report.parent
    if parent.resolve() == directory.resolve() or (
        parent.exists() and directory.exists() and parent.samefile(directory)
    ):
        raise click.UsageError(f"--outfile cannot replace {report.name} in {directory}.")


class CommandPath(click.Path):
    """A path that a command reads or writes, which ``--outfile`` must not replace.

    Use it for every path parameter of a subcommand. Other files in a directory may be
    replaced, so a report can be kept next to a dump.
    """

    def convert(
        self,
        value: str | os.PathLike[str],
        param: click.Parameter | None,
        ctx: click.Context | None,
    ) -> str | bytes | os.PathLike[str]:
        path = super().convert(value, param, ctx)
        if ctx is not None and ctx.obj and isinstance(path, Path):
            check_output_path(ctx, path)
            check_output_directory(ctx, path, _DUMP_FILE_RE)
            report: Path | None = ctx.obj.get("outfile")
            if (
                report is not None
                and report.suffix.lower() == ".gpg"
                and path.is_dir()
                and report.resolve().is_relative_to(path.resolve())
            ):
                raise click.UsageError(f"--outfile cannot replace a password entry in {path}.")
        return path


def render_output(ctx: click.Context, data: Any, *, protect: Path | None = None) -> None:
    check_output_path(ctx, protect)
    fmt = get_output_format(ctx)
    formatted = format_output(data, fmt=fmt)
    outfile: Path | None = ctx.obj.get("outfile")
    if outfile is not None:
        write_output_file(outfile, formatted, force=bool(ctx.obj.get("force", False)))
        return
    if formatted or fmt in ("json", "text", "table"):
        click.echo(formatted)


def emit_text(
    ctx: click.Context,
    message: str,
    *,
    fg: str | None = None,
    is_tty: bool = False,
) -> None:
    outfile: Path | None = ctx.obj.get("outfile")
    if outfile is not None:
        write_output_file(outfile, message, force=bool(ctx.obj.get("force", False)))
        return
    if fg is not None and should_use_color(is_tty=is_tty):
        click.echo(click.style(message, fg=fg))
    else:
        click.echo(message)


def get_cache(ctx: click.Context) -> ResponseCache | None:
    if ctx.obj.get("use_cache", False):
        return ResponseCache()
    return None
