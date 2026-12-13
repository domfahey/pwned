from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import time
import tomllib
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Literal

import httpx
from pydantic import Field, field_validator

from pwned.baseline import (
    BaselineError,
    diff_domain_breaches,
    diff_search_result,
    load_baseline,
    save_baseline,
)
from pwned.client import HIBPClient, HIBPError, NotFoundError
from pwned.filtering import filter_breaches
from pwned.formatting import OutputFormat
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
_PendingBaselines = dict[Path, SearchResult | dict[str, Any]]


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

    webhook_url: str | None = None
    format: WebhookFormat = "auto"
    pagerduty_routing_key: str | None = Field(default=None, repr=False)
    pagerduty_severity: PagerDutySeverity = "error"
    email: EmailNotifyConfig | None = None
    github_issue: GitHubIssueNotifyConfig | None = None


class MonitorConfig(_HIBPBase):
    """Declarative monitoring configuration loaded from pwned.toml."""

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
    raw_text = path.read_text(encoding="utf-8")
    try:
        raw = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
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

    config = MonitorConfig.model_validate(
        {
            **monitor_data,
            "notify": notify_data,
            "accounts": accounts_raw,
            "domains": domains_raw,
        }
    )
    if not config.accounts and not config.domains:
        raise ValueError("Monitor config must define at least one account or domain target.")
    return config


def _baseline_digest(identifier: str) -> str:
    return hashlib.sha256(identifier.lower().encode("utf-8")).hexdigest()[:16]


def _baseline_path(baseline_dir: Path, kind: Literal["account", "domain"], identifier: str) -> Path:
    digest = _baseline_digest(identifier)
    return baseline_dir / f"{kind}_{digest}.json"


def _account_baselines(
    baseline_dir: Path, target: MonitorAccountTarget, *, unique_email: bool
) -> tuple[Path, Path | None]:
    email_digest = _baseline_digest(target.email)
    scope = target.model_dump_json(exclude={"truncate"})
    path = baseline_dir / f"account_{email_digest}_{_baseline_digest(scope)}.json"
    if path.is_file():
        return path, path

    legacy_scope = _baseline_path(baseline_dir, "account", scope)
    previous = legacy_scope if legacy_scope.is_file() else None

    # The old email-only snapshot does not identify its scope. Use it only for
    # an unambiguous target, before any new-format snapshot for this email exists.
    # The old monitor switched filenames as siblings changed, so when both old
    # files exist, take the newer one. Treat conflicting tied files as unknown.
    legacy_email = _baseline_path(baseline_dir, "account", target.email)
    if (
        unique_email
        and legacy_email.is_file()
        and not any(baseline_dir.glob(f"account_{email_digest}_*.json"))
    ):
        if previous is None:
            return path, legacy_email
        email_time = legacy_email.stat().st_mtime_ns
        scoped_time = previous.stat().st_mtime_ns
        if email_time > scoped_time:
            return path, legacy_email
        if email_time == scoped_time and load_baseline(legacy_email) != load_baseline(previous):
            return path, None
    return path, previous


@contextmanager
def _stage_baselines(pending: _PendingBaselines) -> Iterator[Callable[[], None]]:
    baseline_dir = next(iter(pending)).parent
    baseline_dir.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=baseline_dir, prefix=".monitor-") as directory:
        staged = Path(directory)
        backup_dir = staged / "previous"
        backup_dir.mkdir()
        backups: dict[Path, Path] = {}
        for path, snapshot in pending.items():
            try:
                mode = path.lstat().st_mode
            except FileNotFoundError:
                pass
            else:
                if not stat.S_ISREG(mode):
                    raise OSError(f"Baseline destination must be a regular file: {path}")
                backup = backup_dir / path.name
                shutil.copy2(path, backup, follow_symlinks=False)
                backups[path] = backup
            save_baseline(staged / path.name, snapshot)

        with ExitStack() as rollback:

            def publish() -> None:
                for path in pending:
                    os.replace(staged / path.name, path)
                    if path in backups:
                        rollback.callback(os.replace, backups[path], path)
                    else:
                        rollback.callback(path.unlink, missing_ok=True)

            yield publish
            rollback.pop_all()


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
    pending: _PendingBaselines | None,
    on_error: Callable[[HIBPError], None] | None,
    unique_email: bool,
) -> tuple[MonitorAccountResult, int, list[_ObservedExposure]]:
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
        path, previous_path = _account_baselines(baseline_dir, target, unique_email=unique_email)
        previous = load_baseline(previous_path) if previous_path is not None else None
        if pending is not None:
            pending[path] = result
        diffed = diff_search_result(result, previous) if previous is not None else result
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
    previous: dict[str, Any] | None = None
    if baseline_dir is not None:
        path = _baseline_path(baseline_dir, "domain", target.domain)
        if path.is_file():
            loaded = load_baseline(path)
            if not isinstance(loaded, dict):
                raise BaselineError("Baseline domain snapshot must be a JSON object.")
            previous = loaded

    if (
        latest_breach_marker is not None
        and previous is not None
        and previous.get("latest_breach") == latest_breach_marker
    ):
        if not target.include_stealer_logs:
            return MonitorDomainResult(domain=target.domain, status="clean"), 0, True, []
        prev_breaches = previous.get("breaches")
        prev_logs = previous.get("stealer_logs")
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
            pending[path] = {
                "breaches": {} if prev_breaches is None else prev_breaches,
                "stealer_logs": stealer_logs,
                "latest_breach": latest_breach_marker,
            }
        observed = _domain_observed_exposures(
            target.domain, domain_breaches={}, stealer_logs=stealer_logs
        )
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
            snapshot: dict[str, Any] = {
                "breaches": domain_breaches,
                "stealer_logs": stealer_logs,
            }
            if latest_breach_marker is not None:
                snapshot["latest_breach"] = latest_breach_marker
            pending[path] = snapshot
        if previous is not None:
            prev_breaches = previous.get("breaches")
            prev_logs = previous.get("stealer_logs")
            new_aliases = diff_domain_breaches(
                domain_breaches, {} if prev_breaches is None else prev_breaches
            )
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
    pending: _PendingBaselines | None = {} if save_baselines else None

    account_counts = Counter(target.email.lower() for target in config.accounts)
    for idx, account_target in enumerate(config.accounts, start=1):
        if idx > 1 and delay > 0.0:
            sleep(delay)
        result, count, acc_observed = _check_account_target(
            account_target,
            client,
            baseline_dir=config.baseline_dir,
            pending=pending,
            on_error=on_error,
            unique_email=account_counts[account_target.email.lower()] == 1,
        )
        account_results.append(result)
        total_exposures += count
        if result.status != "error":
            checked_targets.append(("account", account_target.email))
            reconcile_scopes.extend(_account_reconcile_scopes(account_target))
            observed_exposures.extend(acc_observed)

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

    report = MonitorReport(
        accounts_checked=len(config.accounts),
        domains_checked=len(config.domains),
        domains_skipped=domains_skipped,
        new_exposures=total_exposures,
        accounts=account_results,
        domains=domain_results,
        webhook_sent=False,
    )
    effective_db_path = db_path_override if db_path_override is not None else config.db_path
    # Stage before delivery. ExitStack unwinds history first, so a failed
    # database commit also rolls back the published files.
    with ExitStack() as stack:
        publish_baselines = stack.enter_context(_stage_baselines(pending)) if pending else None
        if effective_db_path is not None:
            store = stack.enter_context(ExposureHistoryStore(effective_db_path))
            stack.enter_context(store.transaction())
            sync = store.record_snapshot(
                checked_targets=checked_targets,
                observed_exposures=observed_exposures,
                reconcile_scopes=reconcile_scopes,
                accounts_checked=len(config.accounts),
                domains_checked=len(config.domains),
            )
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
