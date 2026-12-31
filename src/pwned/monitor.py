from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import sys
import time
import tomllib
from collections import defaultdict
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from datetime import UTC, date, datetime
from functools import partial
from pathlib import Path
from tempfile import mkdtemp
from typing import Any, Literal, TypedDict
from uuid import uuid4

import httpx
from pydantic import ConfigDict, Field, ValidationError, field_validator

from pwned.baseline import (
    BaselineError,
    _breach_names,
    baseline_file_errors,
    diff_domain_breaches,
    diff_search_result,
    load_baseline,
    save_baseline,
)
from pwned.client import HIBPClient, HIBPError, NotFoundError
from pwned.filtering import filter_breaches
from pwned.formatting import OutputFormat, serialize
from pwned.history import (
    ExposureCategory,
    ExposureHistoryStore,
    ExposureTargetType,
    HistoryTrendSummary,
)
from pwned.models import Breach, NonNegativeInt, SearchResult, _HIBPBase
from pwned.notify import (
    EmailNotifyConfig,
    GitHubIssueNotifyConfig,
    PagerDutySeverity,
    WebhookFormat,
    send_email_notification,
    send_github_issue_notification,
    send_webhook_notification,
)

_ENV_VAR_RE = re.compile(r"\$\{([^}]+)\}")
_ObservedExposure = tuple[ExposureTargetType, str, ExposureCategory, str]
_ReconcileScope = tuple[ExposureTargetType, str, ExposureCategory]
_BaselineVersion = tuple[int, int, int] | None
_PendingBaselines = dict[Path, tuple[_BaselineVersion, dict[str, Any]]]


def _account_reconcile_scopes(target: MonitorAccountTarget) -> list[_ReconcileScope]:
    scopes: list[_ReconcileScope] = [("account", target.email, "paste")]
    if target.domain is None and target.include_unverified and not target.has_breach_filters:
        scopes.append(("account", target.email, "breach"))
    if target.include_stealer_logs:
        scopes.append(("account", target.email, "stealer_log"))
    return scopes


def _domain_reconcile_scopes(
    target: MonitorDomainTarget,
    *,
    was_skipped: bool,
) -> list[_ReconcileScope]:
    scopes: list[_ReconcileScope] = []
    if not was_skipped:
        scopes.append(("domain", target.domain, "alias_breach"))
    if target.include_stealer_logs:
        scopes.append(("domain", target.domain, "alias_stealer_log"))
    return scopes


def _validate_non_empty(value: str, *, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty.")
    return cleaned


class MonitorAccountTarget(_HIBPBase):
    """Account monitoring target parsed from pwned.toml."""

    email: str
    domain: str | None = None
    include_unverified: bool = True
    include_stealer_logs: bool = False
    truncate: bool = True
    since: str | None = None
    data_class: str | None = None
    verified_only: bool = False
    exclude_retired: bool = False

    @property
    def has_breach_filters(self) -> bool:
        return (
            self.since is not None
            or self.data_class is not None
            or self.verified_only
            or self.exclude_retired
        )

    @field_validator("since")
    @classmethod
    def _validate_since(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                date.fromisoformat(value)
            except ValueError:
                raise ValueError("Expected an ISO date such as 2025-01-31.") from None
        return value

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str) -> str:
        return _validate_non_empty(value, field_name="email")


class MonitorDomainTarget(_HIBPBase):
    """Domain monitoring target parsed from pwned.toml."""

    domain: str
    include_stealer_logs: bool = False

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, value: str) -> str:
        return _validate_non_empty(value, field_name="domain")


class MonitorNotifyConfig(_HIBPBase):
    """Notification configuration for monitor alerts."""

    model_config = ConfigDict(hide_input_in_errors=True)

    webhook_url: str | None = Field(default=None, repr=False)
    format: WebhookFormat = "auto"
    pagerduty_routing_key: str | None = Field(default=None, repr=False)
    pagerduty_severity: PagerDutySeverity = "error"
    email: EmailNotifyConfig | None = None
    github_issue: GitHubIssueNotifyConfig | None = None


class MonitorConfig(_HIBPBase):
    """Declarative monitoring configuration loaded from pwned.toml."""

    model_config = ConfigDict(hide_input_in_errors=True)

    baseline_dir: Path | None = None
    db_path: Path | None = None
    cache: bool = False
    format: OutputFormat | None = None
    fail_if_pwned: bool = False
    smart_precheck: bool = False
    rpm: int | None = Field(default=None, ge=1)
    notify: MonitorNotifyConfig = Field(default_factory=MonitorNotifyConfig)
    accounts: list[MonitorAccountTarget] = Field(default_factory=list)
    domains: list[MonitorDomainTarget] = Field(default_factory=list)


class MonitorAccountResult(_HIBPBase):
    """Per-account monitoring outcome."""

    email: str
    new_breaches: list[str] = Field(default_factory=list)
    new_pastes: list[str] = Field(default_factory=list)
    new_stealer_logs: list[str] = Field(default_factory=list)
    status: Literal["pwned", "clean", "error"]
    error: str | None = None


class MonitorDomainResult(_HIBPBase):
    """Per-domain monitoring outcome."""

    domain: str
    new_aliases: dict[str, list[str]] = Field(default_factory=dict)
    new_stealer_logs: dict[str, list[str]] = Field(default_factory=dict)
    status: Literal["pwned", "clean", "error"]
    error: str | None = None


class MonitorReport(_HIBPBase):
    """Aggregate report emitted by run_monitor."""

    accounts_checked: NonNegativeInt
    domains_checked: NonNegativeInt
    accounts_failed: NonNegativeInt = 0
    domains_failed: NonNegativeInt = 0
    domains_skipped: NonNegativeInt = 0
    new_exposures: NonNegativeInt
    resolved_exposures: NonNegativeInt = 0
    accounts: list[MonitorAccountResult] = Field(default_factory=list)
    domains: list[MonitorDomainResult] = Field(default_factory=list)
    webhook_sent: bool = False
    notifications_sent: list[str] = Field(default_factory=list)
    history_summary: HistoryTrendSummary | None = None


def _expand_env_vars(value: str, *, field_name: str = "webhook_url") -> str:
    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        env_val = os.environ.get(name)
        if not env_val:
            raise ValueError(
                f"Environment variable {name!r} referenced in {field_name} is not set."
            )
        return env_val

    return _ENV_VAR_RE.sub(_replace, value)


def load_monitor_config(path: Path) -> MonitorConfig:
    """Load and validate a declarative TOML monitoring configuration."""
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"Invalid TOML in {path}: {exc}") from exc

    monitor_raw = raw.get("monitor", {})
    if not isinstance(monitor_raw, dict):
        raise ValueError("TOML section [monitor] must be a table.")

    notify_raw = raw.get("notify", {})
    if not isinstance(notify_raw, dict):
        raise ValueError("TOML section [notify] must be a table.")

    accounts_raw = raw.get("accounts", [])
    if not isinstance(accounts_raw, list):
        raise ValueError("TOML section [[accounts]] must be an array of tables.")

    domains_raw = raw.get("domains", [])
    if not isinstance(domains_raw, list):
        raise ValueError("TOML section [[domains]] must be an array of tables.")

    notify_data = dict(notify_raw)
    raw_url = notify_data.get("webhook_url")
    if raw_url is not None:
        if not isinstance(raw_url, str):
            raise ValueError("notify.webhook_url must be a string.")
        notify_data["webhook_url"] = _expand_env_vars(raw_url, field_name="webhook_url")

    raw_pd_key = notify_data.get("pagerduty_routing_key")
    if raw_pd_key is not None:
        if not isinstance(raw_pd_key, str):
            raise ValueError("notify.pagerduty_routing_key must be a string.")
        notify_data["pagerduty_routing_key"] = _expand_env_vars(
            raw_pd_key, field_name="notify.pagerduty_routing_key"
        )

    raw_email = notify_data.get("email")
    if raw_email is not None:
        if not isinstance(raw_email, dict):
            raise ValueError("TOML section [notify.email] must be a table.")
        email_data = dict(raw_email)
        for email_key in ("username", "password"):
            raw_val = email_data.get(email_key)
            if isinstance(raw_val, str):
                email_data[email_key] = _expand_env_vars(
                    raw_val, field_name=f"notify.email.{email_key}"
                )
        notify_data["email"] = email_data

    raw_github = notify_data.get("github_issue")
    if raw_github is not None:
        if not isinstance(raw_github, dict):
            raise ValueError("TOML section [notify.github_issue] must be a table.")
        github_data = dict(raw_github)
        raw_token = github_data.get("token")
        if isinstance(raw_token, str):
            github_data["token"] = _expand_env_vars(
                raw_token, field_name="notify.github_issue.token"
            )
        notify_data["github_issue"] = github_data

    monitor_data: dict[str, Any] = dict(monitor_raw)
    raw_baseline_dir = monitor_data.get("baseline_dir")
    if raw_baseline_dir is not None:
        if not isinstance(raw_baseline_dir, (str, Path)):
            raise ValueError("monitor.baseline_dir must be a string path.")
        baseline_path = Path(raw_baseline_dir)
        if not baseline_path.is_absolute():
            baseline_path = path.parent / baseline_path
        monitor_data["baseline_dir"] = baseline_path

    raw_db = monitor_data.pop("db", None)
    if raw_db is None:
        raw_db = monitor_data.get("db_path")
    if raw_db is not None:
        if not isinstance(raw_db, (str, Path)):
            raise ValueError("monitor.db must be a string path.")
        resolved_db = Path(raw_db)
        if not resolved_db.is_absolute():
            resolved_db = path.parent / resolved_db
        monitor_data["db_path"] = resolved_db

    try:
        config = MonitorConfig.model_validate(
            {
                **monitor_data,
                "notify": notify_data,
                "accounts": accounts_raw,
                "domains": domains_raw,
            }
        )
    except ValidationError as exc:
        # Pydantic's message echoes input values, which may hold env-expanded secrets, so
        # build one from "loc" and "msg" alone. errors() takes no arguments here because
        # include_input does not exist in pydantic 2.3, the declared minimum.
        details = "; ".join(
            f"{'.'.join(str(part) for part in err['loc']) or 'config'}: {err['msg']}"
            for err in exc.errors()
        )
        raise ValueError(f"Invalid monitor config in {path}: {details}") from None
    if not config.accounts and not config.domains:
        raise ValueError("Monitor config must define at least one account or domain target.")
    return config


def _baseline_digest(identifier: str) -> str:
    return hashlib.sha256(identifier.lower().encode("utf-8")).hexdigest()[:16]


# Every file name that _baseline_path and the account baselines can produce.
_BASELINE_FILE_RE = re.compile(
    r"(?:account|domain)_[0-9a-f]{16}(?:_(?:[0-9a-f]{16}|pastes|stealer_logs))?\.json"
)


def _baseline_path(baseline_dir: Path, kind: Literal["account", "domain"], identifier: str) -> Path:
    digest = _baseline_digest(identifier)
    return baseline_dir / f"{kind}_{digest}.json"


def _load_account_snapshot(path: Path) -> dict[str, Any]:
    snapshot = load_baseline(path)
    if not isinstance(snapshot, dict):
        raise BaselineError(f"Baseline search result in {path} must be a JSON object.", path=path)
    return snapshot


def _account_field(snapshot: dict[str, Any], field: str, path: Path) -> Any:
    """Check shape here: account diffs mix fields from several files, so they cannot name one."""
    value = snapshot.get(field, [])
    if value is None and field == "stealer_logs":
        return []
    if not isinstance(value, list):
        raise BaselineError(f"Baseline {field} in {path} must be a JSON array.", path=path)
    return value


def _legacy_account_values(
    directory: Path,
    target: MonitorAccountTarget,
    fields: set[str],
    siblings: list[MonitorAccountTarget],
) -> dict[str, Any]:
    """Migrate each category from the newest snapshot that actually checked it."""
    prefix = f"account_{_baseline_digest(target.email)}_"
    shared = fields - {"breaches"}
    scoped: set[Path] = set()
    candidates: set[Path] = set()
    logs_disabled: set[Path] = set()
    for sibling in siblings if shared else [target]:
        for logs in (False, True):
            old = sibling.model_copy(update={"include_stealer_logs": logs})
            scope = old.model_dump_json(exclude={"truncate"})
            legacy = _baseline_path(directory, "account", scope)
            qualified = directory / f"{prefix}{_baseline_digest(scope)}.json"
            candidates.add(legacy)
            if not logs:
                logs_disabled.update((legacy, qualified))
            if sibling == target:
                scoped.add(legacy)
                scoped.add(qualified)

    # Earlier versions used either an email hash or a scope hash alone. Only
    # the later two-hash format can identify scopes no longer in the config.
    email_path = _baseline_path(directory, "account", target.email)
    scopes = set(directory.glob(prefix + "[0-9a-f]" * 16 + ".json"))
    if len(siblings) == 1 and not scopes:
        scoped.add(email_path)
    candidates.update(scoped)
    if shared:
        # Current breach-only files match the legacy glob but never hold pastes or logs.
        scopes.difference_update(_account_breach_path(directory, sibling) for sibling in siblings)
        candidates.update(scopes)
        candidates.add(email_path)

    previous: dict[str, Any] = {}
    timestamps: dict[str, int] = {}
    # Read newest first. An older file can still supply an unchecked category,
    # but a superseded file (even a damaged one) has no bearing on this run.
    files = ((path.stat().st_mtime_ns, path) for path in candidates if path.is_file())
    for timestamp, path in sorted(files, reverse=True):
        eligible = {
            field
            for field in fields
            if (field != "breaches" or path in scoped)
            and (field != "stealer_logs" or path not in logs_disabled)
            and (field not in timestamps or timestamp == timestamps[field])
        }
        if not eligible:
            continue
        snapshot = _load_account_snapshot(path)
        for field in eligible:
            if field == "stealer_logs" and snapshot.get(field) is None:
                continue
            value = _account_field(snapshot, field, path)
            if field not in timestamps:
                previous[field] = value
                timestamps[field] = timestamp
            elif previous[field] != value:
                # Tied files disagree. Report current findings again for this category.
                previous[field] = []
    return previous


def _account_breach_path(directory: Path, target: MonitorAccountTarget) -> Path:
    scope = target.model_dump_json(exclude={"truncate", "include_stealer_logs"})
    return directory / f"account_{_baseline_digest(target.email)}_{_baseline_digest(scope)}.json"


def _account_baselines(
    directory: Path, target: MonitorAccountTarget
) -> dict[str, tuple[Path, _BaselineVersion]]:
    """Capture destination versions before a slow request can be overtaken."""
    prefix = f"account_{_baseline_digest(target.email)}_"
    paths = {
        "breaches": _account_breach_path(directory, target),
        "pastes": directory / f"{prefix}pastes.json",
    }
    if target.include_stealer_logs:
        paths["stealer_logs"] = directory / f"{prefix}stealer_logs.json"
    return {field: (path, _baseline_version(path)) for field, path in paths.items()}


def _mark_full_checks(
    directory: Path,
    snapshots: _PendingBaselines,
    targets_by_email: dict[str, list[MonitorAccountTarget]],
) -> None:
    """A complete check resolves only names absent from all successful checks of that email."""
    for email, targets in targets_by_email.items():
        full = snapshots.get(_account_breach_path(directory, MonitorAccountTarget(email=email)))
        if full is None:
            continue
        # A run ID keeps file-only monitoring independent of timestamp precision and target order.
        check_id = uuid4().hex
        active: set[str] = set()
        for target in targets:
            snapshot = snapshots.get(_account_breach_path(directory, target))
            if snapshot is not None:
                snapshot[1]["full_check"] = check_id
                active.update(_breach_names(snapshot[1]["breaches"]))
        full[1]["active_breaches"] = sorted(active)


def _diff_account(
    directory: Path,
    target: MonitorAccountTarget,
    result: SearchResult,
    snapshots: _PendingBaselines,
    siblings: list[MonitorAccountTarget],
    baselines: dict[str, tuple[Path, _BaselineVersion]],
) -> SearchResult:
    previous: dict[str, Any] = {}
    seen: dict[str, list[Any]] = {}
    last_full_check = None
    for field, (path, initial) in baselines.items():
        if field == "stealer_logs" and result.stealer_logs is None:
            continue
        # Only successful checks contribute, retaining the first version for shared paths.
        version, earlier = snapshots.setdefault(path, (initial, {field: []}))
        seen[field] = earlier[field]
        if version is not None:
            saved = _load_account_snapshot(path)
            previous[field] = _account_field(saved, field, path)
            if field == "breaches":
                last_full_check = saved.get("full_check")

    missing = seen.keys() - previous.keys()
    if missing:
        previous.update(_legacy_account_values(directory, target, missing, siblings))

    # Consult the last committed full check, never a partial result from this run.
    breach_path = baselines["breaches"][0]
    full_path = _account_breach_path(directory, MonitorAccountTarget(email=target.email))
    if breach_path != full_path and full_path.is_file():
        full = _load_account_snapshot(full_path)
        check_id = full.get("full_check")
        snapshots[breach_path][1]["full_check"] = check_id
        if check_id and check_id != last_full_check:
            active = full.get("active_breaches")
            if not isinstance(active, list) or not all(isinstance(name, str) for name in active):
                raise BaselineError(f"Invalid active breaches in {full_path}", path=full_path)
            known = _breach_names(previous.get("breaches", []))
            previous["breaches"] = [{"Name": name} for name in known.intersection(active)]

    # Keep the union seen by sibling targets, even if their responses differ.
    unseen = diff_search_result(result, seen)
    additions = serialize(unseen)
    for field, observations in seen.items():
        observations.extend(additions[field])
    return diff_search_result(unseen, previous)


def _baseline_version(path: Path) -> _BaselineVersion:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise OSError(f"Baseline destination must be a regular file: {path}")
    return info.st_dev, info.st_ino, info.st_mtime_ns


_BASELINE_LOCK_TIMEOUT = 30.0


def _check_baseline_versions(pending: _PendingBaselines) -> None:
    for path, (version, _) in pending.items():
        if _baseline_version(path) != version:
            raise OSError(f"Monitor baseline changed during this run: {path}")


@contextmanager
def _lock_baseline_directory(directory: Path) -> Iterator[None]:
    """Exclude other publishers through commit or rollback, including file-only runs."""
    # Publication is brief, so a concurrent run waits rather than failing after its alerts.
    deadline = time.monotonic() + _BASELINE_LOCK_TIMEOUT
    while True:
        try:
            fd = _try_lock_baseline_directory(directory)
        except (BlockingIOError, FileExistsError) as exc:
            if time.monotonic() >= deadline:
                raise OSError(
                    f"Another monitor run is publishing baselines in {directory}; "
                    f"gave up after {_BASELINE_LOCK_TIMEOUT:g}s"
                ) from exc
            time.sleep(0.05)
        else:
            break
    try:
        yield
    finally:
        os.close(fd)


def _try_lock_baseline_directory(directory: Path) -> int:
    if sys.platform == "win32":
        # Windows cannot flock directories. Delete the marker on close, even on process exit.
        return os.open(directory / ".monitor.lock", os.O_CREAT | os.O_EXCL | os.O_TEMPORARY)
    import fcntl

    fd = os.open(directory, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextmanager
def _stage_baselines(pending: _PendingBaselines) -> Iterator[Callable[[], None]]:
    baseline_dir = next(iter(pending)).parent
    baseline_dir.mkdir(parents=True, exist_ok=True)
    staged = Path(mkdtemp(dir=baseline_dir, prefix=".monitor-recovery-"))
    backup_dir = staged / "previous"
    published: list[Path] = []
    keep_staged = False
    try:
        backup_dir.mkdir()
        _check_baseline_versions(pending)
        for path, (version, snapshot) in pending.items():
            if version is not None:
                shutil.copy2(path, backup_dir / path.name, follow_symlinks=False)
            save_baseline(staged / path.name, snapshot)

        # Hold the lock through the SQLite commit and any rollback it triggers.
        with ExitStack() as locks:

            def publish() -> None:
                locks.enter_context(_lock_baseline_directory(baseline_dir))
                _check_baseline_versions(pending)
                for path in pending:
                    os.replace(staged / path.name, path)
                    published.append(path)

            try:
                yield publish
            except BaseException as error:
                # Even a second interruption during recovery must leave backups intact.
                keep_staged = True
                failures: list[str] = []
                for path in reversed(published):
                    remove = pending[path][0] is None
                    try:
                        if remove:
                            path.unlink(missing_ok=True)
                        else:
                            os.replace(backup_dir / path.name, path)
                    except OSError as failure:
                        action = "remove" if remove else "restore"
                        failures.append(f"{action} {path} ({failure})")
                if failures:
                    raise OSError(
                        f"Monitor publication failed ({error}). "
                        f"Rollback could not {', '.join(failures)}. "
                        f"Recovery data retained at {staged}"
                    ) from error
                keep_staged = False
                raise
    finally:
        if not keep_staged:
            shutil.rmtree(staged)


def _apply_account_filters(result: SearchResult, target: MonitorAccountTarget) -> SearchResult:
    if not target.has_breach_filters:
        return result
    filtered_breaches = filter_breaches(
        result.breaches,
        since=target.since,
        data_class=target.data_class,
        verified_only=target.verified_only,
        exclude_retired=target.exclude_retired,
    )
    return SearchResult(
        breaches=filtered_breaches,
        pastes=result.pastes,
        stealer_logs=result.stealer_logs,
    )


def _account_observed_exposures(email: str, result: SearchResult) -> list[_ObservedExposure]:
    observed: list[_ObservedExposure] = [
        ("account", email, "breach", breach.name) for breach in result.breaches
    ]
    observed.extend(
        ("account", email, "paste", f"{paste.source}:{paste.id}") for paste in result.pastes
    )
    observed.extend(("account", email, "stealer_log", log) for log in (result.stealer_logs or []))
    return observed


def _domain_observed_exposures(
    domain: str,
    *,
    domain_breaches: dict[str, list[str]],
    stealer_logs: dict[str, list[str]],
) -> list[_ObservedExposure]:
    observed: list[_ObservedExposure] = [
        ("domain", domain, "alias_breach", f"{alias}:{breach}")
        for alias, breaches in domain_breaches.items()
        for breach in breaches
    ]
    observed.extend(
        ("domain", domain, "alias_stealer_log", f"{alias}:{log}")
        for alias, logs in stealer_logs.items()
        for log in logs
    )
    return observed


def _check_account_target(
    target: MonitorAccountTarget,
    client: HIBPClient,
    *,
    baseline_dir: Path | None,
    snapshots: _PendingBaselines,
    on_error: Callable[[HIBPError], None] | None,
    siblings: list[MonitorAccountTarget],
) -> tuple[MonitorAccountResult, int, list[_ObservedExposure]]:
    baselines = _account_baselines(baseline_dir, target) if baseline_dir is not None else {}
    try:
        result = client.search_account(
            target.email,
            truncate=target.truncate and not target.has_breach_filters,
            domain=target.domain,
            include_unverified=target.include_unverified,
            include_stealer_logs=target.include_stealer_logs,
        )
    except HIBPError as exc:
        if on_error is not None:
            on_error(exc)
        return (
            MonitorAccountResult(
                email=target.email,
                new_breaches=[],
                new_pastes=[],
                new_stealer_logs=[],
                status="error",
                error=str(exc),
            ),
            0,
            [],
        )

    result = _apply_account_filters(result, target)
    observed = _account_observed_exposures(target.email, result)
    if baseline_dir is not None:
        diffed = _diff_account(baseline_dir, target, result, snapshots, siblings, baselines)
    else:
        diffed = result

    new_breaches = [breach.name for breach in diffed.breaches]
    new_pastes = [f"{paste.source}:{paste.id}" for paste in diffed.pastes]
    new_stealer_logs = list(diffed.stealer_logs or [])
    count = len(new_breaches) + len(new_pastes) + len(new_stealer_logs)
    status: Literal["pwned", "clean"] = "pwned" if count > 0 else "clean"
    return (
        MonitorAccountResult(
            email=target.email,
            new_breaches=new_breaches,
            new_pastes=new_pastes,
            new_stealer_logs=new_stealer_logs,
            status=status,
        ),
        count,
        observed,
    )


def _latest_breach_marker(breach: Breach) -> dict[str, str | None]:
    return {
        "Name": breach.name,
        "AddedDate": breach.added_date.isoformat() if breach.added_date is not None else None,
        "ModifiedDate": (
            breach.modified_date.isoformat() if breach.modified_date is not None else None
        ),
    }


def _check_domain_target(
    target: MonitorDomainTarget,
    client: HIBPClient,
    *,
    baseline_dir: Path | None,
    pending: _PendingBaselines | None,
    on_error: Callable[[HIBPError], None] | None,
    latest_breach_marker: dict[str, str | None] | None = None,
) -> tuple[MonitorDomainResult, int, bool, list[_ObservedExposure]]:
    path: Path | None = None
    version: _BaselineVersion = None
    previous: dict[str, Any] | None = None
    if baseline_dir is not None:
        path = _baseline_path(baseline_dir, "domain", target.domain)
        if path.is_file():
            if pending is not None:
                version = _baseline_version(path)
            loaded = load_baseline(path)
            if not isinstance(loaded, dict):
                raise BaselineError(
                    f"Baseline domain snapshot in {path} must be a JSON object.", path=path
                )
            previous = loaded

    if (
        latest_breach_marker is not None
        and path is not None
        and previous is not None
        and previous.get("latest_breach") == latest_breach_marker
    ):
        if not target.include_stealer_logs:
            return MonitorDomainResult(domain=target.domain, status="clean"), 0, True, []
        prev_breaches = previous.get("breaches", {})
        prev_logs = previous.get("stealer_logs")
        # These are saved again as they are, so check every alias before the request.
        with baseline_file_errors(path):
            diff_domain_breaches(
                dict.fromkeys(prev_breaches, []) if isinstance(prev_breaches, dict) else {},
                prev_breaches,
            )
        try:
            stealer_logs = client.get_stealer_logs_by_email_domain(target.domain)
        except NotFoundError:
            stealer_logs = {}
        except HIBPError as exc:
            if on_error is not None:
                on_error(exc)
            return (
                MonitorDomainResult(
                    domain=target.domain,
                    new_aliases={},
                    new_stealer_logs={},
                    status="error",
                    error=str(exc),
                ),
                0,
                True,
                [],
            )
        if pending is not None and path is not None:
            if path in pending:
                version = pending[path][0]
            pending[path] = (
                version,
                {
                    "breaches": prev_breaches,
                    "stealer_logs": stealer_logs,
                    "latest_breach": latest_breach_marker,
                },
            )
        observed = _domain_observed_exposures(
            target.domain, domain_breaches={}, stealer_logs=stealer_logs
        )
        with baseline_file_errors(path):
            new_stealer_logs = diff_domain_breaches(
                stealer_logs, {} if prev_logs is None else prev_logs
            )
        count = sum(len(v) for v in new_stealer_logs.values())
        return (
            MonitorDomainResult(
                domain=target.domain,
                new_aliases={},
                new_stealer_logs=new_stealer_logs,
                status="pwned" if count > 0 else "clean",
            ),
            count,
            True,
            observed,
        )

    try:
        domain_breaches = client.get_domain_breaches(target.domain)
    except NotFoundError:
        domain_breaches = {}
    except HIBPError as exc:
        if on_error is not None:
            on_error(exc)
        return (
            MonitorDomainResult(
                domain=target.domain,
                new_aliases={},
                new_stealer_logs={},
                status="error",
                error=str(exc),
            ),
            0,
            False,
            [],
        )

    stealer_logs = {}
    if target.include_stealer_logs:
        try:
            stealer_logs = client.get_stealer_logs_by_email_domain(target.domain)
        except NotFoundError:
            stealer_logs = {}
        except HIBPError as exc:
            if on_error is not None:
                on_error(exc)
            return (
                MonitorDomainResult(
                    domain=target.domain,
                    new_aliases={},
                    new_stealer_logs={},
                    status="error",
                    error=str(exc),
                ),
                0,
                False,
                [],
            )

    observed = _domain_observed_exposures(
        target.domain, domain_breaches=domain_breaches, stealer_logs=stealer_logs
    )
    if path is not None:
        if pending is not None:
            # A breach-only check must not clear the last observed logs, including
            # those checked by an earlier target for this domain in the same run.
            version, earlier = pending.get(path, (version, previous or {}))
            snapshot: dict[str, Any] = {
                "breaches": domain_breaches,
                "stealer_logs": (
                    stealer_logs if target.include_stealer_logs else earlier.get("stealer_logs", {})
                ),
            }
            if latest_breach_marker is not None:
                snapshot["latest_breach"] = latest_breach_marker
            pending[path] = version, snapshot
        if previous is not None:
            prev_breaches = previous.get("breaches", {})
            prev_logs = previous.get("stealer_logs") if target.include_stealer_logs else None
            with baseline_file_errors(path):
                new_aliases = diff_domain_breaches(domain_breaches, prev_breaches)
                new_stealer_logs = diff_domain_breaches(
                    stealer_logs, {} if prev_logs is None else prev_logs
                )
        else:
            new_aliases = domain_breaches
            new_stealer_logs = stealer_logs
    else:
        new_aliases = domain_breaches
        new_stealer_logs = stealer_logs

    count = sum(len(v) for v in new_aliases.values()) + sum(
        len(v) for v in new_stealer_logs.values()
    )
    status: Literal["pwned", "clean"] = "pwned" if count > 0 else "clean"
    return (
        MonitorDomainResult(
            domain=target.domain,
            new_aliases=new_aliases,
            new_stealer_logs=new_stealer_logs,
            status=status,
        ),
        count,
        False,
        observed,
    )


class _SnapshotArgs(TypedDict):
    """Keyword arguments shared by the history preview and the final record."""

    checked_targets: list[tuple[ExposureTargetType, str]]
    observed_exposures: list[tuple[ExposureTargetType, str, ExposureCategory, str]]
    reconcile_scopes: list[tuple[ExposureTargetType, str, ExposureCategory]]
    accounts_checked: int
    domains_checked: int
    accounts_failed: int
    domains_failed: int
    timestamp: datetime
    started_after_run_id: int


def run_monitor(
    config: MonitorConfig,
    client: HIBPClient,
    *,
    save_baselines: bool = False,
    smart_precheck_override: bool = False,
    db_path_override: Path | None = None,
    webhook_url_override: str | None = None,
    webhook_format_override: WebhookFormat | None = None,
    pagerduty_routing_key_override: str | None = None,
    sleep: Callable[[float], None] = time.sleep,
    webhook_client: httpx.Client | None = None,
    on_error: Callable[[HIBPError], None] | None = None,
    on_report: Callable[[MonitorReport], None] | None = None,
) -> MonitorReport:
    """Execute checks and commit state after notifications and on_report succeed."""
    delay = 60.0 / config.rpm if config.rpm is not None else 0.0
    account_results: list[MonitorAccountResult] = []
    domain_results: list[MonitorDomainResult] = []
    checked_targets: list[tuple[ExposureTargetType, str]] = []
    reconcile_scopes: list[_ReconcileScope] = []
    observed_exposures: list[_ObservedExposure] = []
    total_exposures = 0
    effective_db_path = db_path_override if db_path_override is not None else config.db_path
    # Take a version before any requests, without holding a transaction over network I/O.
    history_version = 0
    if effective_db_path is not None and effective_db_path.exists():
        with ExposureHistoryStore(effective_db_path) as history:
            history_version = history.latest_run_id()
    # History-only runs also need to detect a baseline replaced during a lookup.
    pending: _PendingBaselines | None = (
        {} if save_baselines or effective_db_path is not None else None
    )

    # Track shared categories even in a read-only run, without publishing them.
    account_snapshots = pending if pending is not None else {}
    targets_by_email: dict[str, list[MonitorAccountTarget]] = defaultdict(list)
    for target in config.accounts:
        targets_by_email[target.email.lower()].append(target)
    for idx, account_target in enumerate(config.accounts, start=1):
        if idx > 1 and delay > 0.0:
            sleep(delay)
        result, count, acc_observed = _check_account_target(
            account_target,
            client,
            baseline_dir=config.baseline_dir,
            snapshots=account_snapshots,
            on_error=on_error,
            siblings=targets_by_email[account_target.email.lower()],
        )
        account_results.append(result)
        total_exposures += count
        if result.status != "error":
            checked_targets.append(("account", account_target.email))
            reconcile_scopes.extend(_account_reconcile_scopes(account_target))
            observed_exposures.extend(acc_observed)

    if save_baselines and config.baseline_dir is not None:
        _mark_full_checks(config.baseline_dir, account_snapshots, targets_by_email)

    effective_precheck = config.smart_precheck or smart_precheck_override
    current_marker: dict[str, str | None] | None = None
    if effective_precheck and config.baseline_dir is not None and config.domains:
        try:
            current_marker = _latest_breach_marker(client.get_latest_breach())
        except HIBPError:
            current_marker = None

    domains_skipped = 0
    for domain_target in config.domains:
        dom_result, count, was_skipped, dom_observed = _check_domain_target(
            domain_target,
            client,
            baseline_dir=config.baseline_dir,
            pending=pending,
            on_error=on_error,
            latest_breach_marker=current_marker,
        )
        if was_skipped:
            domains_skipped += 1
        if dom_result.status != "error":
            if not was_skipped:
                checked_targets.append(("domain", domain_target.domain))
            reconcile_scopes.extend(
                _domain_reconcile_scopes(domain_target, was_skipped=was_skipped)
            )
        observed_exposures.extend(dom_observed)
        domain_results.append(dom_result)
        total_exposures += count

    accounts_failed = sum(result.status == "error" for result in account_results)
    domains_failed = sum(result.status == "error" for result in domain_results)
    report = MonitorReport(
        accounts_checked=len(account_results) - accounts_failed,
        domains_checked=len(domain_results) - domains_failed,
        accounts_failed=accounts_failed,
        domains_failed=domains_failed,
        domains_skipped=domains_skipped,
        new_exposures=total_exposures,
        accounts=account_results,
        domains=domain_results,
        webhook_sent=False,
    )
    # Order: preview history (no lock kept), notify (no locks), then commit history
    # and publish baselines. Notifications never hold the SQLite write lock. ExitStack
    # unwinds history first, so a failed database commit also rolls back published files.
    with ExitStack() as stack:
        publish_baselines = (
            stack.enter_context(_stage_baselines(pending)) if save_baselines and pending else None
        )
        store: ExposureHistoryStore | None = None
        snapshot_args: _SnapshotArgs | None = None
        if effective_db_path is not None:
            store = stack.enter_context(ExposureHistoryStore(effective_db_path))
            snapshot_args = _SnapshotArgs(
                checked_targets=checked_targets,
                observed_exposures=observed_exposures,
                reconcile_scopes=reconcile_scopes,
                accounts_checked=report.accounts_checked,
                domains_checked=report.domains_checked,
                accounts_failed=accounts_failed,
                domains_failed=domains_failed,
                timestamp=datetime.now(UTC),
                started_after_run_id=history_version,
            )
            if not save_baselines and pending:
                _check_baseline_versions(pending)
            sync = store.preview_snapshot(**snapshot_args)
            # A file-only publisher does not take the SQLite write lock.
            if not save_baselines and pending:
                _check_baseline_versions(pending)
            report = report.model_copy(
                update={
                    "resolved_exposures": sync.resolved_exposures,
                    "history_summary": sync.summary,
                }
            )
        report = _notify_monitor(
            report,
            config.notify,
            webhook_url=webhook_url_override or config.notify.webhook_url,
            webhook_format=webhook_format_override or config.notify.format,
            routing_key=pagerduty_routing_key_override or config.notify.pagerduty_routing_key,
            client=webhook_client,
        )
        if on_report is not None:
            on_report(report)
        if store is not None and snapshot_args is not None:
            # Commits when the stack unwinds; rejects targets changed since the run began.
            stack.enter_context(store.transaction())
            if not save_baselines and pending:
                _check_baseline_versions(pending)
            store.record_snapshot(**snapshot_args)
            if not save_baselines and pending:
                _check_baseline_versions(pending)
        if publish_baselines is not None:
            publish_baselines()

    return report


def _notify_monitor(
    report: MonitorReport,
    notify: MonitorNotifyConfig,
    *,
    webhook_url: str | None,
    webhook_format: WebhookFormat,
    routing_key: str | None,
    client: httpx.Client | None,
) -> MonitorReport:
    deliveries: dict[str, Callable[[], object]] = {}
    title = "pwned Monitor Alert"
    if webhook_url:
        deliveries["webhook"] = partial(
            send_webhook_notification,
            webhook_url,
            report,
            fmt=webhook_format,
            title=title,
            routing_key=routing_key,
            severity=notify.pagerduty_severity,
            client=client,
        )
    if notify.email is not None:
        deliveries["email"] = partial(send_email_notification, notify.email, report, title=title)
    if notify.github_issue is not None:
        deliveries["github_issue"] = partial(
            send_github_issue_notification, notify.github_issue, report, title=title, client=client
        )

    sent_channels: list[str] = []
    failures: list[HIBPError | ValueError] = []
    for channel, deliver in deliveries.items():
        try:
            if deliver():
                sent_channels.append(channel)
        except (HIBPError, ValueError) as exc:
            failures.append(exc)
    if failures:
        raise failures[0]

    updates: dict[str, Any] = {}
    if "webhook" in sent_channels:
        updates["webhook_sent"] = True
    if sent_channels or notify.email is not None or notify.github_issue is not None:
        updates["notifications_sent"] = sent_channels
    if updates:
        report = report.model_copy(update=updates)

    return report
