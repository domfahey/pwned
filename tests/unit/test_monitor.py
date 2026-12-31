from __future__ import annotations

import hashlib
import json
import os
import re
import smtplib
import sqlite3
import sys
from contextlib import closing
from datetime import UTC, date, datetime
from email.message import EmailMessage
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

import httpx
import pytest
from pydantic import ValidationError
from pytest_httpx import HTTPXMock

import pwned.monitor as monitor_module
from pwned.baseline import BaselineError, save_baseline
from pwned.client import HIBPClient, HIBPError, NotFoundError
from pwned.formatting import format_output, serialize
from pwned.history import ExposureHistoryStore
from pwned.models import Breach, Paste, SearchResult
from pwned.monitor import (
    MonitorAccountResult,
    MonitorAccountTarget,
    MonitorConfig,
    MonitorDomainResult,
    MonitorDomainTarget,
    MonitorNotifyConfig,
    MonitorReport,
    load_monitor_config,
    run_monitor,
)
from pwned.notify import (
    PAGERDUTY_EVENTS_URL,
    EmailNotifyConfig,
    GitHubIssueNotifyConfig,
)


def _account_hash(email: str) -> str:
    return hashlib.sha256(email.lower().encode("utf-8")).hexdigest()[:16]


def _domain_hash(domain: str) -> str:
    return hashlib.sha256(domain.lower().encode("utf-8")).hexdigest()[:16]


class _StubHIBPClient:
    """Minimal stub implementing the HIBPClient methods used by run_monitor."""

    def __init__(
        self,
        *,
        accounts: dict[str, SearchResult | Exception] | None = None,
        domain_breaches: dict[str, dict[str, list[str]] | Exception] | None = None,
        domain_stealer_logs: dict[str, dict[str, list[str]] | Exception] | None = None,
        latest_breach: Breach | Exception | None = None,
    ) -> None:
        self._accounts = accounts or {}
        self._domain_breaches = domain_breaches or {}
        self._domain_stealer_logs = domain_stealer_logs or {}
        self._latest_breach = latest_breach
        self.account_calls: list[dict[str, Any]] = []
        self.domain_breach_calls: list[str] = []
        self.domain_stealer_calls: list[str] = []
        self.latest_breach_calls = 0

    def get_latest_breach(self) -> Breach:
        self.latest_breach_calls += 1
        if isinstance(self._latest_breach, Exception):
            raise self._latest_breach
        if self._latest_breach is None:
            raise AssertionError("latest_breach not configured on stub")
        return self._latest_breach

    def search_account(
        self,
        account: str,
        *,
        truncate: bool = True,
        domain: str | None = None,
        include_unverified: bool = True,
        include_stealer_logs: bool = False,
    ) -> SearchResult:
        self.account_calls.append(
            {
                "account": account,
                "truncate": truncate,
                "domain": domain,
                "include_unverified": include_unverified,
                "include_stealer_logs": include_stealer_logs,
            }
        )
        outcome = self._accounts[account]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def get_domain_breaches(self, domain: str) -> dict[str, list[str]]:
        self.domain_breach_calls.append(domain)
        outcome = self._domain_breaches[domain]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def get_stealer_logs_by_email_domain(self, domain: str) -> dict[str, list[str]]:
        self.domain_stealer_calls.append(domain)
        outcome = self._domain_stealer_logs[domain]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def test_monitor_models_validation_and_immutability() -> None:
    account = MonitorAccountTarget(email="  alice@example.com  ")
    assert account.email == "alice@example.com"
    assert account.include_unverified is True
    assert account.include_stealer_logs is False
    assert account.truncate is True
    assert account.verified_only is False
    assert account.exclude_retired is False

    with pytest.raises(ValidationError):
        account.email = "bob@example.com"
    with pytest.raises(ValidationError):
        MonitorAccountTarget(email="   ")

    domain = MonitorDomainTarget(domain="  example.com  ")
    assert domain.domain == "example.com"
    assert domain.include_stealer_logs is False
    with pytest.raises(ValidationError):
        MonitorDomainTarget(domain="")

    notify = MonitorNotifyConfig()
    assert notify.webhook_url is None
    assert notify.format == "auto"

    cfg = MonitorConfig()
    assert cfg.baseline_dir is None
    assert cfg.cache is False
    assert cfg.format is None
    assert cfg.fail_if_pwned is False
    assert cfg.rpm is None
    assert cfg.accounts == []
    assert cfg.domains == []

    with pytest.raises(ValidationError):
        MonitorConfig(rpm=0)

    acc_res = MonitorAccountResult(email="alice@example.com", status="clean")
    assert acc_res.new_breaches == []
    assert acc_res.new_pastes == []
    assert acc_res.new_stealer_logs == []
    assert acc_res.error is None

    dom_res = MonitorDomainResult(domain="example.com", status="clean")
    assert dom_res.new_aliases == {}
    assert dom_res.new_stealer_logs == {}
    assert dom_res.error is None

    report = MonitorReport(accounts_checked=1, domains_checked=0, new_exposures=0)
    assert report.accounts == []
    assert report.domains == []
    assert report.webhook_sent is False


def test_load_monitor_config_full_and_relative_baseline_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SLACK_TOKEN", "T00/B00/XXX")
    toml_path = tmp_path / "pwned.toml"
    toml_path.write_text(
        """
[monitor]
baseline_dir = ".baselines"
cache = true
format = "json"
fail_if_pwned = true
rpm = 12

[notify]
webhook_url = "https://hooks.slack.com/services/${SLACK_TOKEN}"
format = "slack"

[[accounts]]
email = "alice@example.com"
domain = "adobe.com"
include_unverified = false
include_stealer_logs = true
truncate = false
since = "2020-01-01"
data_class = "Passwords"
verified_only = true
exclude_retired = true

[[domains]]
domain = "example.com"
include_stealer_logs = true
""".strip(),
        encoding="utf-8",
    )

    cfg = load_monitor_config(toml_path)
    assert cfg.baseline_dir == tmp_path / ".baselines"
    assert cfg.cache is True
    assert cfg.format == "json"
    assert cfg.fail_if_pwned is True
    assert cfg.rpm == 12
    assert cfg.notify.webhook_url == "https://hooks.slack.com/services/T00/B00/XXX"
    assert cfg.notify.format == "slack"
    assert len(cfg.accounts) == 1
    assert cfg.accounts[0].email == "alice@example.com"
    assert cfg.accounts[0].domain == "adobe.com"
    assert cfg.accounts[0].include_unverified is False
    assert cfg.accounts[0].include_stealer_logs is True
    assert cfg.accounts[0].truncate is False
    assert cfg.accounts[0].since == "2020-01-01"
    assert cfg.accounts[0].data_class == "Passwords"
    assert cfg.accounts[0].verified_only is True
    assert cfg.accounts[0].exclude_retired is True
    assert len(cfg.domains) == 1
    assert cfg.domains[0].domain == "example.com"
    assert cfg.domains[0].include_stealer_logs is True


def test_load_monitor_config_absolute_baseline_dir_and_env_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    abs_dir = tmp_path / "abs-baselines"
    toml_path = tmp_path / "pwned.toml"
    toml_path.write_text(
        f"""
[monitor]
baseline_dir = "{abs_dir.as_posix()}"

[[domains]]
domain = "example.com"
""".strip(),
        encoding="utf-8",
    )
    cfg = load_monitor_config(toml_path)
    assert cfg.baseline_dir == abs_dir

    # Missing env var
    monkeypatch.delenv("MISSING_HOOK", raising=False)
    toml_path.write_text(
        """
[notify]
webhook_url = "https://example.com/${MISSING_HOOK}"

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(
        ValueError,
        match="Environment variable 'MISSING_HOOK' referenced in webhook_url is not set.",
    ):
        load_monitor_config(toml_path)

    # Empty env var
    monkeypatch.setenv("EMPTY_HOOK", "")
    toml_path.write_text(
        """
[notify]
webhook_url = "${EMPTY_HOOK}"

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(
        ValueError, match="Environment variable 'EMPTY_HOOK' referenced in webhook_url is not set."
    ):
        load_monitor_config(toml_path)


def test_load_monitor_config_validation_errors(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_monitor_config(tmp_path / "does_not_exist.toml")

    bad_toml = tmp_path / "bad.toml"
    bad_toml.write_text("[monitor\nbroken =", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid TOML"):
        load_monitor_config(bad_toml)

    no_targets = tmp_path / "empty.toml"
    no_targets.write_text("[monitor]\ncache = true\n", encoding="utf-8")
    with pytest.raises(
        ValueError, match="Monitor config must define at least one account or domain target."
    ):
        load_monitor_config(no_targets)

    bad_monitor_type = tmp_path / "bad_monitor.toml"
    bad_monitor_type.write_text('monitor = "invalid"\n', encoding="utf-8")
    with pytest.raises(ValueError, match=r"\[monitor\]"):
        load_monitor_config(bad_monitor_type)

    bad_notify_type = tmp_path / "bad_notify.toml"
    bad_notify_type.write_text('notify = "invalid"\n', encoding="utf-8")
    with pytest.raises(ValueError, match=r"\[notify\]"):
        load_monitor_config(bad_notify_type)

    bad_accounts_type = tmp_path / "bad_accounts.toml"
    bad_accounts_type.write_text('accounts = "invalid"\n', encoding="utf-8")
    with pytest.raises(ValueError, match=r"\[\[accounts\]\]"):
        load_monitor_config(bad_accounts_type)

    bad_domains_type = tmp_path / "bad_domains.toml"
    bad_domains_type.write_text('domains = "invalid"\n', encoding="utf-8")
    with pytest.raises(ValueError, match=r"\[\[domains\]\]"):
        load_monitor_config(bad_domains_type)

    bad_webhook_type = tmp_path / "bad_webhook.toml"
    bad_webhook_type.write_text(
        "[notify]\nwebhook_url = 123\n\n[[accounts]]\nemail = 'a@b.com'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_monitor_config(bad_webhook_type)

    bad_baseline_type = tmp_path / "bad_baseline.toml"
    bad_baseline_type.write_text(
        "[monitor]\nbaseline_dir = 123\n\n[[accounts]]\nemail = 'a@b.com'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="baseline_dir"):
        load_monitor_config(bad_baseline_type)


def test_run_monitor_accounts_filtering_errors_and_rpm_pacing() -> None:
    cfg = MonitorConfig(
        rpm=60,
        accounts=[
            MonitorAccountTarget(
                email="alice@example.com",
                domain="adobe.com",
                include_unverified=False,
                include_stealer_logs=True,
                truncate=False,
                since="2020-01-01",
                data_class="Passwords",
                verified_only=True,
                exclude_retired=True,
            ),
            MonitorAccountTarget(email="bob@example.com"),
            MonitorAccountTarget(email="carol@example.com"),
        ],
    )

    alice_result = SearchResult(
        breaches=[
            Breach(
                Name="KeepMe",
                BreachDate=date(2022, 5, 1),
                DataClasses=["Passwords"],
                IsVerified=True,
                IsRetired=False,
            ),
            Breach(
                Name="TooOld",
                BreachDate=date(2018, 1, 1),
                DataClasses=["Passwords"],
                IsVerified=True,
                IsRetired=False,
            ),
            Breach(
                Name="Retired",
                BreachDate=date(2023, 1, 1),
                DataClasses=["Passwords"],
                IsVerified=True,
                IsRetired=True,
            ),
        ],
        pastes=[Paste(Source="Pastebin", Id="abc123")],
        stealer_logs=["evil.example"],
    )
    bob_result = SearchResult(breaches=[], pastes=[], stealer_logs=None)

    stub = _StubHIBPClient(
        accounts={
            "alice@example.com": alice_result,
            "bob@example.com": bob_result,
            "carol@example.com": HIBPError("API down"),
        }
    )
    sleeps: list[float] = []

    report = run_monitor(cfg, stub, sleep=sleeps.append)  # type: ignore[arg-type]

    assert sleeps == [1.0, 1.0]
    assert stub.account_calls[0] == {
        "account": "alice@example.com",
        "truncate": False,
        "domain": "adobe.com",
        "include_unverified": False,
        "include_stealer_logs": True,
    }
    assert (report.accounts_checked, report.accounts_failed) == (2, 1)
    assert (report.domains_checked, report.domains_failed) == (0, 0)
    assert report.new_exposures == 3
    assert report.webhook_sent is False

    assert report.accounts[0] == MonitorAccountResult(
        email="alice@example.com",
        new_breaches=["KeepMe"],
        new_pastes=["Pastebin:abc123"],
        new_stealer_logs=["evil.example"],
        status="pwned",
    )
    assert report.accounts[1] == MonitorAccountResult(
        email="bob@example.com",
        new_breaches=[],
        new_pastes=[],
        new_stealer_logs=[],
        status="clean",
    )
    assert report.accounts[2] == MonitorAccountResult(
        email="carol@example.com",
        new_breaches=[],
        new_pastes=[],
        new_stealer_logs=[],
        status="error",
        error="API down",
    )


def test_run_monitor_domains_and_error_handling() -> None:
    cfg = MonitorConfig(
        domains=[
            MonitorDomainTarget(domain="pwned.example", include_stealer_logs=True),
            MonitorDomainTarget(domain="clean.example", include_stealer_logs=True),
            MonitorDomainTarget(domain="err1.example", include_stealer_logs=True),
            MonitorDomainTarget(domain="err2.example", include_stealer_logs=True),
            MonitorDomainTarget(domain="nologs.example", include_stealer_logs=False),
        ]
    )
    stub = _StubHIBPClient(
        domain_breaches={
            "pwned.example": {"alice": ["Adobe", "LinkedIn"]},
            "clean.example": NotFoundError("Not found"),
            "err1.example": HIBPError("Forbidden"),
            "err2.example": {"bob": ["Canva"]},
            "nologs.example": {},
        },
        domain_stealer_logs={
            "pwned.example": {"alice": ["stealer.site"]},
            "clean.example": NotFoundError("Not found"),
            "err2.example": HIBPError("Stealer error"),
        },
    )

    report = run_monitor(cfg, stub)  # type: ignore[arg-type]

    assert stub.domain_stealer_calls == ["pwned.example", "clean.example", "err2.example"]
    assert (report.accounts_checked, report.accounts_failed) == (0, 0)
    assert (report.domains_checked, report.domains_failed) == (3, 2)
    assert report.new_exposures == 3
    assert report.domains[0] == MonitorDomainResult(
        domain="pwned.example",
        new_aliases={"alice": ["Adobe", "LinkedIn"]},
        new_stealer_logs={"alice": ["stealer.site"]},
        status="pwned",
    )
    assert report.domains[1] == MonitorDomainResult(
        domain="clean.example",
        new_aliases={},
        new_stealer_logs={},
        status="clean",
    )
    assert report.domains[2] == MonitorDomainResult(
        domain="err1.example",
        new_aliases={},
        new_stealer_logs={},
        status="error",
        error="Forbidden",
    )
    assert report.domains[3] == MonitorDomainResult(
        domain="err2.example",
        new_aliases={},
        new_stealer_logs={},
        status="error",
        error="Stealer error",
    )
    assert report.domains[4] == MonitorDomainResult(
        domain="nologs.example",
        new_aliases={},
        new_stealer_logs={},
        status="clean",
    )


def test_run_monitor_baselines_safe_names_diff_and_save_order(tmp_path: Path) -> None:
    baseline_dir = tmp_path / "baselines"
    traversal_email = "../../etc/passwd@example.com"
    cfg = MonitorConfig(
        baseline_dir=baseline_dir,
        accounts=[MonitorAccountTarget(email=traversal_email, include_stealer_logs=True)],
        domains=[MonitorDomainTarget(domain="Example.COM", include_stealer_logs=True)],
    )

    # First run: save initial baselines and report initial exposures
    stub1 = _StubHIBPClient(
        accounts={
            traversal_email: SearchResult(
                breaches=[Breach(Name="Adobe")],
                pastes=[Paste(Source="Pastebin", Id="1")],
                stealer_logs=["log1"],
            )
        },
        domain_breaches={"Example.COM": {"alice": ["Adobe"]}},
        domain_stealer_logs={"Example.COM": {"alice": ["log1"]}},
    )
    report1 = run_monitor(cfg, stub1, save_baselines=True)  # type: ignore[arg-type]
    assert report1.new_exposures == 5

    scope = cfg.accounts[0].model_dump_json(exclude={"truncate", "include_stealer_logs"})
    account_name = f"account_{_account_hash(traversal_email)}_{_account_hash(scope)}.json"
    acc_file = baseline_dir / account_name
    dom_file = baseline_dir / f"domain_{_domain_hash('Example.COM')}.json"
    assert acc_file.is_file()
    assert (baseline_dir / f"account_{_account_hash(traversal_email)}_pastes.json").is_file()
    assert (baseline_dir / f"account_{_account_hash(traversal_email)}_stealer_logs.json").is_file()
    assert dom_file.is_file()
    assert acc_file.parent == baseline_dir
    assert dom_file.parent == baseline_dir

    # Second run with identical results and save_baselines=False -> 0 new exposures
    report2 = run_monitor(cfg, stub1, save_baselines=False)  # type: ignore[arg-type]
    assert report2.new_exposures == 0
    assert report2.accounts[0].status == "clean"
    assert report2.domains[0].status == "clean"

    # Third run with new exposures AND save_baselines=True:
    # Must read prior baseline BEFORE saving so diff only sees newly added items!
    stub2 = _StubHIBPClient(
        accounts={
            traversal_email: SearchResult(
                breaches=[Breach(Name="Adobe"), Breach(Name="LinkedIn")],
                pastes=[Paste(Source="Pastebin", Id="1"), Paste(Source="Ghostbin", Id="2")],
                stealer_logs=["log1", "log2"],
            )
        },
        domain_breaches={"Example.COM": {"alice": ["Adobe", "LinkedIn"]}},
        domain_stealer_logs={"Example.COM": {"alice": ["log1", "log2"]}},
    )
    report3 = run_monitor(cfg, stub2, save_baselines=True)  # type: ignore[arg-type]
    assert report3.new_exposures == 5
    assert report3.accounts[0].new_breaches == ["LinkedIn"]
    assert report3.accounts[0].new_pastes == ["Ghostbin:2"]
    assert report3.accounts[0].new_stealer_logs == ["log2"]
    assert report3.domains[0].new_aliases == {"alice": ["LinkedIn"]}
    assert report3.domains[0].new_stealer_logs == {"alice": ["log2"]}

    # Fourth run after save_baselines=True -> updated baseline has everything, so 0 new
    report4 = run_monitor(cfg, stub2, save_baselines=False)  # type: ignore[arg-type]
    assert report4.new_exposures == 0


def test_account_baseline_follows_scope_when_siblings_change(tmp_path: Path) -> None:
    first = MonitorAccountTarget(email="alice@example.com", domain="one.example")
    second = first.model_copy(update={"domain": "two.example"})
    found = SearchResult(breaches=[Breach(Name="Adobe")])
    clean = SearchResult()
    client = Mock(spec=HIBPClient)
    counts = []
    for targets, results in [
        ([first], [found]),
        ([first, second], [found, clean]),
        ([first, second], [clean, clean]),
        ([first], [found]),
    ]:
        client.search_account.side_effect = results
        config = MonitorConfig(baseline_dir=tmp_path, accounts=targets)
        counts.append(run_monitor(config, client, save_baselines=True).new_exposures)
    assert counts == [1, 0, 0, 1]


def test_complete_check_rearms_only_missing_breaches_for_that_email(tmp_path: Path) -> None:
    full = MonitorAccountTarget(email="ALICE@example.com")
    first = MonitorAccountTarget(email=full.email.lower(), verified_only=True)
    second = first.model_copy(update={"verified_only": False, "include_unverified": False})
    other = first.model_copy(update={"email": "bob@example.com"})
    kept = Breach(Name="StillPresent", IsVerified=True)
    returned = Breach(Name="Returning", IsVerified=True)
    both = SearchResult(breaches=[kept, returned])
    client = Mock(spec=HIBPClient)
    filtered = MonitorConfig(baseline_dir=tmp_path, accounts=[first, second, other])
    unfiltered = MonitorConfig(baseline_dir=tmp_path, accounts=[full])
    client.search_account.return_value = both
    assert run_monitor(filtered, client, save_baselines=True).new_exposures == 6

    # A partial check, an unsaved run and a failed full lookup cannot retire other scopes.
    client.search_account.return_value = SearchResult()
    partial = full.model_copy(update={"domain": "elsewhere.test"})
    run_monitor(
        MonitorConfig(baseline_dir=tmp_path, accounts=[partial]), client, save_baselines=True
    )
    run_monitor(unfiltered, client)
    client.search_account.side_effect = HIBPError("unavailable")
    run_monitor(unfiltered, client, save_baselines=True)
    client.search_account.side_effect = None
    client.search_account.return_value = both
    assert run_monitor(filtered, client).new_exposures == 0

    client.search_account.return_value = SearchResult(breaches=[kept])
    run_monitor(unfiltered, client, save_baselines=True)
    client.search_account.return_value = both
    for save in (False, True):
        report = run_monitor(filtered, client, save_baselines=save)
        assert [account.new_breaches for account in report.accounts] == [
            ["Returning"],
            ["Returning"],
            [],
        ]
    assert run_monitor(filtered, client).new_exposures == 0


@pytest.mark.parametrize("full_first", [True, False])
def test_same_run_observation_survives_an_empty_full_check(
    tmp_path: Path, full_first: bool
) -> None:
    full = MonitorAccountTarget(email="alice@example.com")
    narrow = full.model_copy(update={"domain": "one.test"})
    other = full.model_copy(update={"include_unverified": False})
    saved = MonitorConfig(
        baseline_dir=tmp_path, db_path=tmp_path / "history.db", accounts=[narrow, other]
    )
    found = SearchResult(breaches=[Breach(Name="Demo")])
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = found
    assert run_monitor(saved, client, save_baselines=True).new_exposures == 2
    targets = [full, narrow] if full_first else [narrow, full]
    client.search_account.side_effect = [SearchResult() if t == full else found for t in targets]
    mixed = saved.model_copy(update={"accounts": targets})
    report = run_monitor(mixed, client, save_baselines=True)
    assert report.new_exposures == report.resolved_exposures == 0
    client.search_account.side_effect = None
    # The inactive filter also stays current when any sibling still saw Demo.
    report = run_monitor(saved, client)
    assert report.history_summary is not None
    assert report.new_exposures == report.history_summary.new_in_latest_run == 0


def test_failed_filter_does_not_prevent_a_complete_check_from_resolving_a_breach(
    tmp_path: Path,
) -> None:
    full = MonitorAccountTarget(email="alice@example.com")
    narrow = full.model_copy(update={"domain": "one.test"})
    config = MonitorConfig(baseline_dir=tmp_path, accounts=[narrow])
    mixed = config.model_copy(update={"accounts": [full, narrow]})
    client = Mock(spec=HIBPClient)
    found = SearchResult(breaches=[Breach(Name="Demo")])
    client.search_account.side_effect = [found, SearchResult(), HIBPError("offline"), found]
    run_monitor(config, client, save_baselines=True)
    assert run_monitor(mixed, client, save_baselines=True).accounts[1].status == "error"
    assert run_monitor(config, client, save_baselines=True).new_exposures == 1


def test_invalid_full_check_cannot_silently_hide_filtered_alerts(tmp_path: Path) -> None:
    full = MonitorAccountTarget(email="alice@example.com")
    narrow = full.model_copy(update={"domain": "one.test"})
    scope = full.model_dump_json(exclude={"truncate", "include_stealer_logs"})
    path = tmp_path / f"account_{_account_hash(full.email)}_{_account_hash(scope)}.json"
    save_baseline(path, {"breaches": [], "full_check": "abc", "active_breaches": [1]})
    config = MonitorConfig(baseline_dir=tmp_path, accounts=[narrow])
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = SearchResult(breaches=[Breach(Name="Demo")])
    with pytest.raises(BaselineError, match="Invalid active breaches"):
        run_monitor(config, client, save_baselines=True)
    assert list(tmp_path.iterdir()) == [path]


def test_only_breaches_follow_account_filters(tmp_path: Path) -> None:
    first = MonitorAccountTarget(
        email="alice@example.com", domain="one.example", include_stealer_logs=True
    )
    second = first.model_copy(update={"domain": "two.example"})
    disabled = second.model_copy(update={"include_stealer_logs": False})
    breach = Breach(Name="Demo")
    paste = Paste(Source="Example", Id="1")
    found = SearchResult(breaches=[breach], pastes=[paste], stealer_logs=["log"])
    client = Mock(spec=HIBPClient)
    counts = []
    for target, result in [
        (first, found),
        (second, found),  # Different breach scope, same pastes and logs.
        (disabled, SearchResult(breaches=[breach])),  # Resolves only the paste.
        (first, found),  # Paste reappears. The unchecked log is still known.
        (second, SearchResult(breaches=[breach], pastes=[paste], stealer_logs=[])),
        (first, found),  # The log now reappears too.
    ]:
        client.search_account.return_value = result
        config = MonitorConfig(baseline_dir=tmp_path, accounts=[target])
        account = run_monitor(config, client, save_baselines=True).accounts[0]
        counts.append((account.new_breaches, account.new_pastes, account.new_stealer_logs))
    assert counts == [
        (["Demo"], ["Example:1"], ["log"]),
        (["Demo"], [], []),
        ([], [], []),
        ([], ["Example:1"], []),
        ([], [], []),
        ([], [], ["log"]),
    ]


@pytest.mark.parametrize("save", [False, True])
def test_shared_categories_alert_once_per_email_across_siblings(tmp_path: Path, save: bool) -> None:
    first = MonitorAccountTarget(
        email="alice@example.com", domain="one.example", include_stealer_logs=True
    )
    second = first.model_copy(update={"domain": "two.example", "include_stealer_logs": False})
    config = MonitorConfig(baseline_dir=tmp_path, accounts=[first, second])
    client = Mock(spec=HIBPClient)
    paste = Paste(Source="Example", Id="1")
    client.search_account.side_effect = [
        SearchResult(pastes=[paste], stealer_logs=["log"]),
        SearchResult(pastes=[paste]),
    ] * 2
    report = run_monitor(config, client, save_baselines=save)
    assert report.new_exposures == 2
    assert report.accounts[0].new_pastes == ["Example:1"]
    assert report.accounts[1].new_pastes == []
    assert run_monitor(config, client).new_exposures == (0 if save else 2)


def test_shared_snapshots_keep_every_observation_from_this_run(tmp_path: Path) -> None:
    first = MonitorAccountTarget(
        email="alice@example.com", domain="one.example", include_stealer_logs=True
    )
    second = first.model_copy(update={"domain": "two.example"})
    config = MonitorConfig(baseline_dir=tmp_path, accounts=[first, second])
    client = Mock(spec=HIBPClient)
    found = SearchResult(pastes=[Paste(Source="Example", Id="1")], stealer_logs=["log"])
    clean = SearchResult(stealer_logs=[])
    client.search_account.side_effect = [
        found,
        clean,
        clean,
        found,
        found,
        found,
        clean,
        clean,
        found,
        found,
    ]

    # Whichever target sees an exposure, it stays active until both stop seeing it.
    assert [run_monitor(config, client, save_baselines=True).new_exposures for _ in range(5)] == [
        2,
        0,
        0,
        0,
        2,
    ]


@pytest.mark.parametrize("smart_precheck", [False, True])
def test_domain_log_history_survives_disabled_checks(tmp_path: Path, smart_precheck: bool) -> None:
    target = MonitorDomainTarget(domain="example.com", include_stealer_logs=True)
    enabled = MonitorConfig(
        baseline_dir=tmp_path / "state",
        db_path=tmp_path / "history.db",
        domains=[target],
        smart_precheck=smart_precheck,
    )
    disabled = enabled.model_copy(update={"domains": [MonitorDomainTarget(domain=target.domain)]})
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {}
    logs = {"alice": ["log.example"]}
    client.get_stealer_logs_by_email_domain.side_effect = [logs, logs, {}, logs]
    client.get_latest_breach.return_value = Breach(Name="First")
    assert run_monitor(enabled, client, save_baselines=True).new_exposures == 1

    # A changed marker forces a full breach check even with smart precheck enabled.
    client.get_latest_breach.return_value = Breach(Name="Second")
    client.get_domain_breaches.return_value = {"bob": ["Second"]}
    paused = run_monitor(disabled, client, save_baselines=True)
    assert paused.domains[0].new_aliases == {"bob": ["Second"]}
    assert paused.domains[0].new_stealer_logs == {}
    assert paused.resolved_exposures == 0
    client.get_stealer_logs_by_email_domain.assert_called_once_with(target.domain)

    resumed = run_monitor(enabled, client, save_baselines=True)
    assert resumed.domains_skipped == int(smart_precheck)
    assert resumed.history_summary is not None
    assert resumed.new_exposures == resumed.history_summary.new_in_latest_run == 0
    assert run_monitor(enabled, client, save_baselines=True).resolved_exposures == 1
    assert run_monitor(enabled, client, save_baselines=True).domains[0].new_stealer_logs == logs


def test_disabled_domain_target_preserves_logs_checked_earlier_in_run(tmp_path: Path) -> None:
    target = MonitorDomainTarget(domain="example.com", include_stealer_logs=True)
    config = MonitorConfig(
        baseline_dir=tmp_path, domains=[target, MonitorDomainTarget(domain=target.domain)]
    )
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {}
    client.get_stealer_logs_by_email_domain.return_value = {"alice": ["log.example"]}
    assert run_monitor(config, client, save_baselines=True).new_exposures == 1
    assert run_monitor(config, client).new_exposures == 0


def test_null_stealer_logs_baseline_reports_current_logs_as_new(tmp_path: Path) -> None:
    target = MonitorAccountTarget(email="alice@example.com", include_stealer_logs=True)
    config = MonitorConfig(baseline_dir=tmp_path, accounts=[target])
    path = tmp_path / f"account_{_account_hash(target.email)}_stealer_logs.json"
    path.write_text('{"stealer_logs": null}')
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = SearchResult(stealer_logs=["log.example"])

    report = run_monitor(config, client, save_baselines=True)

    assert report.accounts[0].new_stealer_logs == ["log.example"]
    assert json.loads(path.read_text())["stealer_logs"] == ["log.example"]


def test_explicit_null_since_means_no_date_filter() -> None:
    target = MonitorAccountTarget(email="alice@example.com", since=None)
    assert target.since is None
    assert not target.has_breach_filters


def test_invalid_account_snapshot_is_preserved_on_error(tmp_path: Path) -> None:
    target = MonitorAccountTarget(email="alice@example.com")
    config = MonitorConfig(baseline_dir=tmp_path, accounts=[target])
    path = tmp_path / f"account_{_account_hash(target.email)}_pastes.json"
    path.write_text("[]")
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = SearchResult()
    with pytest.raises(BaselineError, match="JSON object"):
        run_monitor(config, client, save_baselines=True)
    assert path.read_text() == "[]"


@pytest.mark.parametrize("latest_found", [False, True])
@pytest.mark.parametrize("reverse", [False, True])
def test_account_migration_shares_legacy_sibling_observations(
    tmp_path: Path, latest_found: bool, reverse: bool
) -> None:
    first = MonitorAccountTarget(
        email="alice@example.com", domain="one.example", include_stealer_logs=True
    )
    second = first.model_copy(update={"domain": "two.example"})
    found = SearchResult(pastes=[Paste(Source="Example", Id="1")], stealer_logs=["log"])
    clean = SearchResult(stealer_logs=[])
    for target, timestamp, present in [(first, 100, not latest_found), (second, 102, latest_found)]:
        scope = target.model_dump_json(exclude={"truncate"})
        path = tmp_path / f"account_{_account_hash(scope)}.json"
        save_baseline(path, found if present else clean)
        os.utime(path, (timestamp, timestamp))

    targets = [second, first] if reverse else [first, second]
    config = MonitorConfig(baseline_dir=tmp_path, accounts=targets)
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = found
    assert run_monitor(config, client, save_baselines=True).new_exposures == (
        0 if latest_found else 2
    )
    assert run_monitor(config, client).new_exposures == 0


@pytest.mark.parametrize(
    ("corrupt_time", "check_logs", "required"),
    [
        pytest.param(99, False, False, id="superseded"),
        pytest.param(99, True, True, id="older-logs-needed"),
        pytest.param(100, False, True, id="tied"),
        pytest.param(101, False, True, id="newer"),
    ],
)
def test_account_migration_reads_only_required_snapshots(
    tmp_path: Path, corrupt_time: int, check_logs: bool, required: bool
) -> None:
    target = MonitorAccountTarget(email="alice@example.com", include_stealer_logs=check_logs)
    config = MonitorConfig(baseline_dir=tmp_path, accounts=[target])
    scope = target.model_dump_json(exclude={"truncate"})
    corrupt = tmp_path / f"account_{_account_hash(scope)}.json"
    valid = tmp_path / f"account_{_account_hash(target.email)}.json"
    current = SearchResult(breaches=[Breach(Name="Demo")], pastes=[Paste(Source="Demo", Id="1")])
    corrupt.write_text("{")
    save_baseline(valid, current)
    os.utime(corrupt, (corrupt_time, corrupt_time))
    os.utime(valid, (100, 100))
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = (
        current.model_copy(update={"stealer_logs": ["log"]}) if check_logs else current
    )
    if required:
        with pytest.raises(BaselineError, match="Invalid baseline JSON"):
            run_monitor(config, client, save_baselines=True)
        assert set(tmp_path.iterdir()) == {corrupt, valid}
    else:
        assert run_monitor(config, client, save_baselines=True).new_exposures == 0
    assert corrupt.read_text() == "{"


@pytest.mark.parametrize("old_style", [False, True])
def test_account_migration_skips_damaged_log_disabled_scope(
    tmp_path: Path, old_style: bool
) -> None:
    enabled = MonitorAccountTarget(email="alice@example.com", include_stealer_logs=True)
    disabled = enabled.model_copy(update={"include_stealer_logs": False})
    config = MonitorConfig(baseline_dir=tmp_path, accounts=[enabled])
    prefix = "account_" if old_style else f"account_{_account_hash(enabled.email)}_"
    checked_scope = enabled.model_dump_json(exclude={"truncate"})
    skipped_scope = disabled.model_dump_json(exclude={"truncate"})
    checked = tmp_path / f"{prefix}{_account_hash(checked_scope)}.json"
    skipped = tmp_path / f"{prefix}{_account_hash(skipped_scope)}.json"
    current = SearchResult(breaches=[Breach(Name="Demo")], pastes=[Paste(Source="Demo", Id="1")])
    client = Mock(spec=HIBPClient)
    if old_style:
        latest = tmp_path / f"account_{_account_hash(enabled.email)}.json"
        save_baseline(latest, current)
        os.utime(latest, (120, 120))
    else:
        # The latest per-category files already cover everything except logs.
        client.search_account.return_value = current
        run_monitor(config, client, save_baselines=True)
    save_baseline(checked, SearchResult(stealer_logs=["seen"]))
    skipped.write_text("{")
    os.utime(checked, (100, 100))
    os.utime(skipped, (110, 110))
    client.search_account.return_value = current.model_copy(
        update={"stealer_logs": ["seen", "new"]}
    )
    result = run_monitor(config, client, save_baselines=True)
    assert result.new_exposures == 1
    assert result.accounts[0].new_stealer_logs == ["new"]
    assert skipped.read_text() == "{"
    assert run_monitor(config, client).new_exposures == 0


def test_account_migration_ignores_unrelated_files(tmp_path: Path) -> None:
    target = MonitorAccountTarget(email="alice@example.com")
    config = MonitorConfig(baseline_dir=tmp_path, accounts=[target])
    digest = _account_hash(target.email)
    found = SearchResult(breaches=[Breach(Name="Demo")])
    save_baseline(tmp_path / f"account_{digest}.json", found)
    unrelated = tmp_path / f"account_{digest}_unrelated-report.json"
    unrelated.write_text("not a baseline")
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = found
    assert run_monitor(config, client, save_baselines=True).new_exposures == 0
    assert unrelated.read_text() == "not a baseline"


@pytest.mark.parametrize("old_style", [False, True])
def test_account_migrates_both_log_settings_by_category(tmp_path: Path, old_style: bool) -> None:
    enabled = MonitorAccountTarget(email="alice@example.com", include_stealer_logs=True)
    disabled = enabled.model_copy(update={"include_stealer_logs": False})
    found = SearchResult(breaches=[Breach(Name="Demo")], stealer_logs=["log"])
    prefix = "account_" if old_style else f"account_{_account_hash(enabled.email)}_"
    for target, snapshot, timestamp in [(enabled, found, 100), (disabled, SearchResult(), 102)]:
        scope = target.model_dump_json(exclude={"truncate"})
        path = tmp_path / f"{prefix}{_account_hash(scope)}.json"
        save_baseline(path, snapshot)
        os.utime(path, (timestamp, timestamp))
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = found
    config = MonitorConfig(baseline_dir=tmp_path, accounts=[enabled])
    result = run_monitor(config, client, save_baselines=True).accounts[0]
    assert result.new_breaches == ["Demo"]
    assert result.new_stealer_logs == []
    assert run_monitor(config, client).new_exposures == 0


@pytest.mark.parametrize("scoped", [False, True])
def test_existing_account_baseline_migrates_once(tmp_path: Path, scoped: bool) -> None:
    first = MonitorAccountTarget(email="alice@example.com", domain="one.example")
    second = first.model_copy(update={"domain": "two.example"})
    identifier = first.model_dump_json(exclude={"truncate"}) if scoped else first.email
    legacy = tmp_path / f"account_{_account_hash(identifier)}.json"
    found = SearchResult(breaches=[Breach(Name="Adobe")])
    save_baseline(legacy, found)
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = found

    config = MonitorConfig(baseline_dir=tmp_path, accounts=[first])
    assert run_monitor(config, client, save_baselines=True).new_exposures == 0
    config = config.model_copy(update={"accounts": [second]})
    assert run_monitor(config, client, save_baselines=True).new_exposures == 1


@pytest.mark.parametrize(
    ("email_timestamp", "unique_email", "email_found", "expected_new"),
    [
        pytest.param(102, True, False, 1, id="email-newer"),
        pytest.param(100, True, False, 0, id="scope-newer"),
        pytest.param(101, True, False, 1, id="same-time-conflict"),
        pytest.param(101, True, True, 0, id="same-time-agreement"),
        pytest.param(102, False, False, 0, id="multiple-scopes"),
    ],
)
def test_account_baseline_migrates_latest_legacy_snapshot(
    tmp_path: Path, email_timestamp: int, unique_email: bool, email_found: bool, expected_new: int
) -> None:
    first = MonitorAccountTarget(email="alice@example.com", domain="one.example")
    second = first.model_copy(update={"domain": "two.example"})
    scope = first.model_dump_json(exclude={"truncate"})
    legacy_scope = tmp_path / f"account_{_account_hash(scope)}.json"
    legacy_email = tmp_path / f"account_{_account_hash(first.email)}.json"
    found = SearchResult(breaches=[Breach(Name="Adobe")])
    clean = SearchResult()
    save_baseline(legacy_scope, found)
    save_baseline(legacy_email, found if email_found else clean)
    os.utime(legacy_scope, (101, 101))
    os.utime(legacy_email, (email_timestamp, email_timestamp))

    targets = [first] if unique_email else [first, second]
    config = MonitorConfig(baseline_dir=tmp_path, accounts=targets)
    client = Mock(spec=HIBPClient)
    results = [found] if unique_email else [found, clean]
    client.search_account.side_effect = results * 2

    assert run_monitor(config, client, save_baselines=True).new_exposures == expected_new
    assert run_monitor(config, client).new_exposures == 0


@pytest.mark.parametrize("block_snapshot", [False, True])
def test_invalid_baseline_directory_does_not_deliver_or_commit_history(
    tmp_path: Path, block_snapshot: bool
) -> None:
    baseline_dir = tmp_path / "blocked"
    blocked = baseline_dir
    if block_snapshot:
        blocked = baseline_dir / f"domain_{_domain_hash('example.com')}.json"
        blocked.mkdir(parents=True)
    unrelated = blocked / "notes" if block_snapshot else blocked
    unrelated.write_text("unrelated file", encoding="utf-8")
    db_path = tmp_path / "history.db"
    config = MonitorConfig(
        baseline_dir=baseline_dir,
        db_path=db_path,
        domains=[MonitorDomainTarget(domain="example.com")],
    )
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {"ops": ["Adobe"]}
    deliver = Mock()

    with pytest.raises(OSError):
        run_monitor(config, client, save_baselines=True, on_report=deliver)

    with ExposureHistoryStore(db_path) as store:
        assert store.get_trend_summary().total_runs == 0
    deliver.assert_not_called()
    assert unrelated.read_text(encoding="utf-8") == "unrelated file"
    blocked.rename(tmp_path / "original")
    report = run_monitor(config, client, save_baselines=True)
    assert report.new_exposures == 1
    assert report.history_summary is not None
    assert report.history_summary.new_in_latest_run == 1


def test_late_baseline_publication_failure_restores_files_and_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    baseline_dir = tmp_path / "baselines"
    db_path = tmp_path / "history.db"
    domains = ["first.example", "second.example", "third.example"]
    paths = [baseline_dir / f"domain_{_domain_hash(domain)}.json" for domain in domains]
    save_baseline(paths[0], {"breaches": {"ops": ["Adobe"]}, "stealer_logs": {}})
    original = paths[0].read_bytes()
    config = MonitorConfig(
        baseline_dir=baseline_dir,
        db_path=db_path,
        domains=[MonitorDomainTarget(domain=domain) for domain in domains],
    )
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {"ops": ["Adobe", "LinkedIn"]}
    replace = os.replace

    def fail_last_publication(source: Path, destination: Path) -> None:
        if destination == paths[2]:
            raise OSError("baseline publication failed")
        replace(source, destination)

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", fail_last_publication)
        with pytest.raises(OSError, match="baseline publication failed"):
            run_monitor(config, client, save_baselines=True)

    with ExposureHistoryStore(db_path) as store:
        assert store.get_trend_summary().total_runs == 0
    assert list(baseline_dir.iterdir()) == paths[:1]
    assert paths[0].read_bytes() == original
    assert run_monitor(config, client, save_baselines=True).new_exposures == 5


@pytest.mark.parametrize("failure", ["restore", "both", "interrupt"])
def test_failed_baseline_restore_preserves_recovery_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    baseline_dir = tmp_path / "baselines"
    db_path = tmp_path / "history.db"
    domains = ["first.example", "second.example", "third.example"]
    paths = [baseline_dir / f"domain_{_domain_hash(domain)}.json" for domain in domains]
    save_baseline(paths[0], {"breaches": {"ops": ["Old"]}, "stealer_logs": {}})
    original = paths[0].read_bytes()
    config = MonitorConfig(
        baseline_dir=baseline_dir,
        db_path=db_path,
        domains=[MonitorDomainTarget(domain=domain) for domain in domains],
    )
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {"ops": ["New"]}
    replace = os.replace
    unlink = Path.unlink

    def fail_publish_and_restore(source: Path, destination: Path) -> None:
        if destination == paths[2]:
            raise OSError("baseline publication failed")
        if source.parent.name == "previous" and destination == paths[0]:
            if failure == "interrupt":
                raise KeyboardInterrupt
            raise PermissionError("baseline restore failed")
        replace(source, destination)

    def remove_new(path: Path, *, missing_ok: bool = False) -> None:
        if failure == "both" and path == paths[1]:
            raise PermissionError("new baseline removal failed")
        unlink(path, missing_ok=missing_ok)

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", fail_publish_and_restore)
        patch.setattr(Path, "unlink", remove_new)
        with pytest.raises(KeyboardInterrupt if failure == "interrupt" else OSError) as caught:
            run_monitor(config, client, save_baselines=True)

    recovery_paths = list(baseline_dir.glob(".monitor-recovery-*"))
    assert len(recovery_paths) == 1
    recovery_path = recovery_paths[0]
    if failure != "interrupt":
        assert str(recovery_path) in str(caught.value)
        assert "baseline publication failed" in str(caught.value)
        assert "baseline restore failed" in str(caught.value)
        assert str(paths[0]) in str(caught.value)
        assert isinstance(caught.value.__cause__, OSError)
    assert (recovery_path / "previous" / paths[0].name).read_bytes() == original
    if os.name != "nt":
        assert recovery_path.stat().st_mode & 0o077 == 0
    if failure == "both":
        assert "new baseline removal failed" in str(caught.value)
        assert str(paths[1]) in str(caught.value)
    assert paths[1].exists() == (failure == "both")
    assert not paths[2].exists()
    with ExposureHistoryStore(db_path) as store:
        assert store.get_trend_summary().total_runs == 0


@pytest.mark.parametrize("previously_present", [True, False])
def test_failed_monitor_preserves_an_intervening_commit(
    tmp_path: Path, previously_present: bool
) -> None:
    directory = tmp_path / "baselines"
    first = MonitorDomainTarget(domain="first.example")
    second = MonitorDomainTarget(domain="second.example")
    writer = MonitorConfig(baseline_dir=directory, domains=[first], db_path=tmp_path / "writer.db")
    interrupted = MonitorConfig(baseline_dir=directory, domains=[first, second])
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {"ops": ["Adobe"]}
    if previously_present:
        run_monitor(writer, client, save_baselines=True)
        client.get_domain_breaches.return_value = {}

    def commit_before_publication(report: MonitorReport) -> None:
        run_monitor(writer, client, save_baselines=True)
        # Block the second destination after both snapshots have been staged.
        (directory / f"domain_{_domain_hash(second.domain)}.json").mkdir()

    with pytest.raises(OSError, match="baseline changed"):
        run_monitor(interrupted, client, save_baselines=True, on_report=commit_before_publication)

    client.get_domain_breaches.return_value = {"ops": ["Adobe"]}
    retry = run_monitor(writer, client, save_baselines=True)
    assert retry.history_summary is not None
    expected = 1 if previously_present else 0
    assert retry.new_exposures == retry.history_summary.new_in_latest_run == expected


@pytest.mark.parametrize("previously_present", [False, True])
@pytest.mark.parametrize("save", [False, True])
def test_inflight_account_cannot_erase_newer_findings(
    tmp_path: Path, previously_present: bool, save: bool
) -> None:
    config = MonitorConfig(
        baseline_dir=tmp_path / "state",
        db_path=tmp_path / "history.db",
        accounts=[MonitorAccountTarget(email="alice@example.com", include_stealer_logs=True)],
    )
    writer = Mock(spec=HIBPClient)
    clean = SearchResult(stealer_logs=[])
    if previously_present:
        writer.search_account.return_value = clean
        run_monitor(config, writer, save_baselines=True)
    writer.search_account.return_value = SearchResult(
        breaches=[Breach(Name="Demo")], pastes=[Paste(Source="Demo", Id="1")], stealer_logs=["log"]
    )

    def delayed_response(*args: Any, **kwargs: Any) -> SearchResult:
        assert run_monitor(config, writer, save_baselines=True).new_exposures == 3
        return clean

    stale = Mock(spec=HIBPClient)
    stale.search_account.side_effect = delayed_response
    deliver = Mock()
    with pytest.raises(OSError, match="baseline changed"):
        run_monitor(config, stale, save_baselines=save, on_report=deliver)
    deliver.assert_not_called()
    retry = run_monitor(config, writer, save_baselines=True)
    assert retry.history_summary is not None
    assert retry.history_summary.total_runs == 2 + int(previously_present)
    assert retry.history_summary.active_exposures == 3
    assert retry.new_exposures == retry.history_summary.new_in_latest_run == 0


@pytest.mark.parametrize("baseline_dir", [False, True])
@pytest.mark.parametrize("stale_finding", [False, True])
def test_history_only_run_rejects_a_newer_snapshot(
    tmp_path: Path, baseline_dir: bool, stale_finding: bool
) -> None:
    db = tmp_path / "history.db"
    config = MonitorConfig(
        baseline_dir=tmp_path / "state" if baseline_dir else None,
        db_path=db,
        accounts=[MonitorAccountTarget(email="alice@example.com")],
    )
    found = SearchResult(breaches=[Breach(Name="Demo")])
    clean = SearchResult()
    writer = Mock(spec=HIBPClient)
    if stale_finding:
        writer.search_account.return_value = found
        run_monitor(config, writer)
    writer.search_account.return_value = clean if stale_finding else found

    def delayed_response(*args: Any, **kwargs: Any) -> SearchResult:
        run_monitor(config, writer)
        return found if stale_finding else clean

    stale = Mock(spec=HIBPClient)
    stale.search_account.side_effect = delayed_response
    deliver = Mock()
    with pytest.raises(OSError, match="history changed"):
        run_monitor(config, stale, on_report=deliver)
    deliver.assert_not_called()
    with ExposureHistoryStore(db) as store:
        summary = store.get_trend_summary()
        assert summary.total_runs == 1 + int(stale_finding)
        assert summary.active_exposures == int(not stale_finding)
        assert summary.total_resolved == int(stale_finding)
    # A fresh sequential run may still change the finding.
    writer.search_account.return_value = found if stale_finding else clean
    retry = run_monitor(config, writer)
    assert retry.history_summary is not None
    assert retry.history_summary.active_exposures == int(stale_finding)


def test_overlapping_history_checks_for_distinct_targets_can_both_commit(tmp_path: Path) -> None:
    db = tmp_path / "history.db"
    first = MonitorConfig(accounts=[MonitorAccountTarget(email="alice@example.com")], db_path=db)
    second = MonitorConfig(accounts=[MonitorAccountTarget(email="bob@example.com")], db_path=db)
    writer = Mock(spec=HIBPClient)
    writer.search_account.return_value = SearchResult(breaches=[Breach(Name="Demo")])

    def delayed_response(*args: Any, **kwargs: Any) -> SearchResult:
        run_monitor(second, writer)
        return SearchResult(breaches=[Breach(Name="Other")])

    client = Mock(spec=HIBPClient)
    client.search_account.side_effect = delayed_response
    report = run_monitor(first, client)
    assert report.history_summary is not None
    assert report.history_summary.total_runs == report.history_summary.active_exposures == 2


def test_history_only_run_rechecks_files_before_delivery(tmp_path: Path) -> None:
    db = tmp_path / "history.db"
    config = MonitorConfig(
        baseline_dir=tmp_path / "state",
        db_path=db,
        accounts=[MonitorAccountTarget(email="alice@example.com")],
    )
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = SearchResult(breaches=[Breach(Name="Demo")])
    record = ExposureHistoryStore.record_snapshot

    def record_then_publish(store: ExposureHistoryStore, **kwargs: Any) -> Any:
        result = record(store, **kwargs)
        files_only = config.model_copy(update={"db_path": None})
        run_monitor(files_only, client, save_baselines=True)
        return result

    deliver = Mock()
    with (
        patch.object(ExposureHistoryStore, "record_snapshot", record_then_publish),
        pytest.raises(OSError, match="baseline changed"),
    ):
        run_monitor(config, client, on_report=deliver)
    deliver.assert_not_called()
    with ExposureHistoryStore(db) as store:
        assert store.get_trend_summary().total_runs == 0


def test_failed_account_lookup_preserves_saved_categories(tmp_path: Path) -> None:
    config = MonitorConfig(
        baseline_dir=tmp_path,
        accounts=[MonitorAccountTarget(email="alice@example.com", include_stealer_logs=True)],
    )
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = SearchResult(
        breaches=[Breach(Name="Demo")], stealer_logs=["log"]
    )
    run_monitor(config, client, save_baselines=True)
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    client.search_account.side_effect = HIBPError("failed")
    assert run_monitor(config, client, save_baselines=True).accounts[0].status == "error"
    assert {p: p.read_bytes() for p in tmp_path.iterdir()} == before


@pytest.mark.parametrize("save", [False, True])
@pytest.mark.parametrize("logs_only", [False, True])
def test_monitor_rejects_a_baseline_changed_between_read_and_staging(
    tmp_path: Path, save: bool, logs_only: bool
) -> None:
    config = MonitorConfig(
        baseline_dir=tmp_path,
        db_path=tmp_path / "history.db",
        domains=[MonitorDomainTarget(domain="example.com", include_stealer_logs=logs_only)],
        smart_precheck=logs_only,
    )
    client = Mock(spec=HIBPClient)
    client.get_latest_breach.return_value = Breach(Name="Marker")
    client.get_domain_breaches.return_value = {}
    found = {"ops": ["Adobe"]}
    lookup = client.get_stealer_logs_by_email_domain if logs_only else client.get_domain_breaches
    lookup.return_value = found
    run_monitor(config, client, save_baselines=True)

    def resolve_during_lookup(domain: str) -> dict[str, list[str]]:
        other = Mock(spec=HIBPClient)
        other.get_latest_breach.return_value = Breach(Name="Marker")
        other.get_domain_breaches.return_value = {}
        other.get_stealer_logs_by_email_domain.return_value = {}
        assert run_monitor(config, other, save_baselines=True).resolved_exposures == 1
        return found

    lookup.side_effect = resolve_during_lookup
    deliver = Mock()
    with pytest.raises(OSError, match="baseline changed"):
        run_monitor(config, client, save_baselines=save, on_report=deliver)
    deliver.assert_not_called()
    lookup.side_effect = None
    retry = run_monitor(config, client, save_baselines=True)
    assert retry.history_summary is not None
    assert retry.history_summary.total_runs == 3
    assert retry.new_exposures == retry.history_summary.new_in_latest_run == 1


def test_monitor_rejects_overlapping_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = MonitorDomainTarget(domain="example.com")
    config = MonitorConfig(baseline_dir=tmp_path, domains=[target])
    baseline = tmp_path / f"domain_{_domain_hash(target.domain)}.json"
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {"ops": ["Adobe"]}
    replace = os.replace

    def publish_concurrently(source: Path, destination: Path) -> None:
        replace(source, destination)
        if destination == baseline:
            monkeypatch.setattr(os, "replace", replace)
            with pytest.raises(OSError, match="Another monitor run is publishing baselines"):
                run_monitor(config, client, save_baselines=True)

    monkeypatch.setattr(monitor_module, "_BASELINE_LOCK_TIMEOUT", 0.1)
    monkeypatch.setattr(os, "replace", publish_concurrently)
    run_monitor(config, client, save_baselines=True)
    assert run_monitor(config, client, save_baselines=True).new_exposures == 0


def test_windows_publication_lock_is_exclusive_and_released_on_failure(tmp_path: Path) -> None:
    with patch("pwned.monitor.sys", platform="win32"), patch("pwned.monitor.os") as windows:
        windows.O_CREAT, windows.O_EXCL, windows.O_TEMPORARY = 1, 2, 4
        with (
            pytest.raises(OSError, match="commit failed"),
            monitor_module._lock_baseline_directory(tmp_path),
        ):
            windows.open.assert_called_once_with(tmp_path / ".monitor.lock", 1 | 2 | 4)
            windows.close.assert_not_called()
            raise OSError("commit failed")
        windows.close.assert_called_once_with(windows.open.return_value)


def test_windows_publication_lock_waits_for_existing_marker(tmp_path: Path) -> None:
    with (
        patch("pwned.monitor.sys", platform="win32"),
        patch("pwned.monitor.os") as windows,
        patch("pwned.monitor.time.sleep") as sleep,
    ):
        windows.O_CREAT, windows.O_EXCL, windows.O_TEMPORARY = 1, 2, 4
        windows.open.side_effect = [FileExistsError(), 7]
        with monitor_module._lock_baseline_directory(tmp_path):
            assert windows.open.call_count == 2
        sleep.assert_called_once()
        windows.close.assert_called_once_with(7)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX flock")
def test_publication_lock_waits_for_a_concurrent_publisher(tmp_path: Path) -> None:
    if sys.platform == "win32":  # Narrows the platform for mypy; skipif already skips.
        return
    import fcntl
    import threading

    holder = os.open(tmp_path, os.O_RDONLY)
    fcntl.flock(holder, fcntl.LOCK_EX)
    released: list[bool] = []

    def release_lock() -> None:
        released.append(True)  # Before closing, because the waiter can run right after it.
        os.close(holder)

    release = threading.Timer(0.2, release_lock)
    release.start()
    try:
        with monitor_module._lock_baseline_directory(tmp_path):
            assert released
    finally:
        release.join()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX flock")
def test_publication_lock_timeout_names_the_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if sys.platform == "win32":  # Narrows the platform for mypy; skipif already skips.
        return
    import fcntl

    monkeypatch.setattr(monitor_module, "_BASELINE_LOCK_TIMEOUT", 0.1)
    holder = os.open(tmp_path, os.O_RDONLY)
    fcntl.flock(holder, fcntl.LOCK_EX)
    try:
        with (
            pytest.raises(OSError, match="Another monitor run is publishing baselines"),
            monitor_module._lock_baseline_directory(tmp_path),
        ):
            pass
    finally:
        os.close(holder)


def test_run_monitor_corrupt_domain_baseline_raises_value_error(tmp_path: Path) -> None:
    baseline_dir = tmp_path / "baselines"
    baseline_dir.mkdir()
    dom_file = baseline_dir / f"domain_{_domain_hash('example.com')}.json"
    dom_file.write_text(json.dumps(["not", "a", "dict"]), encoding="utf-8")

    cfg = MonitorConfig(
        baseline_dir=baseline_dir,
        domains=[MonitorDomainTarget(domain="example.com")],
    )
    stub = _StubHIBPClient(domain_breaches={"example.com": {"alice": ["Adobe"]}})

    with pytest.raises(ValueError, match="JSON object"):
        run_monitor(cfg, stub)  # type: ignore[arg-type]


def test_run_monitor_webhooks_and_formatting(httpx_mock: Any) -> None:
    webhook_url = "https://hooks.slack.com/services/T00/B00/XXX"
    override_url = "https://discord.com/api/webhooks/123/token"
    cfg = MonitorConfig(
        notify=MonitorNotifyConfig(webhook_url=webhook_url, format="slack"),
        accounts=[MonitorAccountTarget(email="alice@example.com")],
    )

    # Clean run -> webhook NOT sent
    clean_stub = _StubHIBPClient(accounts={"alice@example.com": SearchResult()})
    with httpx.Client() as wh_client:
        clean_report = run_monitor(
            cfg,
            clean_stub,  # type: ignore[arg-type]
            webhook_client=wh_client,
        )
    assert clean_report.webhook_sent is False
    assert len(httpx_mock.get_requests()) == 0

    # Pwned run with overrides -> webhook sent to override_url with discord format
    httpx_mock.add_response(url=override_url, status_code=200, json={"ok": True})
    pwned_stub = _StubHIBPClient(
        accounts={"alice@example.com": SearchResult(breaches=[Breach(Name="Adobe")])}
    )
    with httpx.Client() as wh_client:
        pwned_report = run_monitor(
            cfg,
            pwned_stub,  # type: ignore[arg-type]
            webhook_url_override=override_url,
            webhook_format_override="discord",
            webhook_client=wh_client,
        )
    assert pwned_report.webhook_sent is True
    req = httpx_mock.get_request()
    assert req is not None
    body = json.loads(req.content.decode("utf-8"))
    assert body["content"] == "pwned Monitor Alert"
    assert "embeds" in body

    # Verify MonitorReport renders cleanly across format_output modes
    md = format_output(pwned_report, fmt="markdown")
    assert "## Monitor Report" in md
    assert "### Accounts" in md
    assert "### Domains" in md
    html_out = format_output(pwned_report, fmt="html")
    assert "<h1>Monitor Report</h1>" in html_out
    json_out = json.loads(format_output(pwned_report, fmt="json"))
    assert json_out["new_exposures"] == 1
    assert json_out["webhook_sent"] is True


def test_run_monitor_smart_precheck_skips_unchanged_domains_and_handles_edge_cases(
    tmp_path: Path,
) -> None:
    from datetime import UTC, datetime

    baseline_dir = tmp_path / "baselines"
    toml_path = tmp_path / "pwned.toml"
    toml_path.write_text(
        """
[monitor]
baseline_dir = "baselines"
smart_precheck = true

[[domains]]
domain = "example.com"

[[domains]]
domain = "stealer.example"
include_stealer_logs = true
""".strip(),
        encoding="utf-8",
    )
    cfg = load_monitor_config(toml_path)
    assert cfg.smart_precheck is True

    latest_v1 = Breach(
        Name="BreachV1",
        AddedDate=datetime(2026, 1, 1, tzinfo=UTC),
        ModifiedDate=datetime(2026, 1, 2, tzinfo=UTC),
    )
    stub1 = _StubHIBPClient(
        domain_breaches={
            "example.com": {"alice": ["Adobe"]},
            "stealer.example": {"bob": ["Adobe"]},
        },
        domain_stealer_logs={"stealer.example": {"bob": ["log1.test"]}},
        latest_breach=latest_v1,
    )
    # 1. Initial run: no saved marker or baselines -> queries everything and saves marker.
    report1 = run_monitor(cfg, stub1, save_baselines=True)  # type: ignore[arg-type]
    assert stub1.latest_breach_calls == 1
    assert stub1.domain_breach_calls == ["example.com", "stealer.example"]
    assert stub1.domain_stealer_calls == ["stealer.example"]
    assert report1.domains_skipped == 0
    assert report1.new_exposures == 3
    ex_file = baseline_dir / f"domain_{_domain_hash('example.com')}.json"
    st_file = baseline_dir / f"domain_{_domain_hash('stealer.example')}.json"
    assert json.loads(ex_file.read_text(encoding="utf-8"))["latest_breach"]["Name"] == "BreachV1"
    assert json.loads(st_file.read_text(encoding="utf-8"))["latest_breach"]["Name"] == "BreachV1"
    assert not (baseline_dir / "_latest_breach.json").exists()

    # 2. Second run with identical latestBreach: skips domain breach calls,
    # still runs stealer logs for stealer.example and reports new stealer log!
    stub2 = _StubHIBPClient(
        domain_breaches={},
        domain_stealer_logs={"stealer.example": {"bob": ["log1.test", "log2.test"]}},
        latest_breach=latest_v1,
    )
    report2 = run_monitor(cfg, stub2, save_baselines=True)  # type: ignore[arg-type]
    assert stub2.latest_breach_calls == 1
    assert stub2.domain_breach_calls == []
    assert stub2.domain_stealer_calls == ["stealer.example"]
    assert report2.domains_skipped == 2
    assert report2.new_exposures == 1
    assert report2.domains[0] == MonitorDomainResult(domain="example.com", status="clean")
    assert report2.domains[1] == MonitorDomainResult(
        domain="stealer.example",
        new_aliases={},
        new_stealer_logs={"bob": ["log2.test"]},
        status="pwned",
    )

    # 2b. Skipped domain with stealer logs returning 404 or HIBPError handled cleanly.
    stub2_err = _StubHIBPClient(
        domain_breaches={},
        domain_stealer_logs={"stealer.example": NotFoundError("Not found")},
        latest_breach=latest_v1,
    )
    report2_404 = run_monitor(cfg, stub2_err, save_baselines=False)  # type: ignore[arg-type]
    assert report2_404.domains_skipped == 2
    assert report2_404.domains[1].status == "clean"

    stub2_fail = _StubHIBPClient(
        domain_breaches={},
        domain_stealer_logs={"stealer.example": HIBPError("Stealer 503")},
        latest_breach=latest_v1,
    )
    report2_fail = run_monitor(cfg, stub2_fail, save_baselines=False)  # type: ignore[arg-type]
    assert report2_fail.domains_skipped == 2
    assert report2_fail.domains[1].status == "error"
    assert report2_fail.domains[1].error == "Stealer 503"

    # 3. Newly added domain without baseline is NOT skipped even when latestBreach unchanged.
    cfg_with_new = MonitorConfig(
        baseline_dir=baseline_dir,
        smart_precheck=False,
        domains=[
            MonitorDomainTarget(domain="example.com"),
            MonitorDomainTarget(domain="brandnew.example"),
        ],
    )
    stub3 = _StubHIBPClient(
        domain_breaches={"brandnew.example": {"carol": ["Canva"]}},
        latest_breach=latest_v1,
    )
    report3 = run_monitor(
        cfg_with_new,
        stub3,  # type: ignore[arg-type]
        save_baselines=True,
        smart_precheck_override=True,
    )
    assert stub3.domain_breach_calls == ["brandnew.example"]
    assert report3.domains_skipped == 1
    assert report3.new_exposures == 1

    # 4. Per-domain marker: temporarily omit stealer.example while BreachV2 arrives.
    # example.com errors (stays at V1); brandnew.example succeeds (advances to V2).
    latest_v2 = Breach(Name="BreachV2")
    stub4 = _StubHIBPClient(
        domain_breaches={
            "example.com": HIBPError("Upstream 503"),
            "brandnew.example": {"carol": ["Canva"]},
        },
        latest_breach=latest_v2,
    )
    report4 = run_monitor(
        cfg_with_new,
        stub4,  # type: ignore[arg-type]
        save_baselines=True,
        smart_precheck_override=True,
    )
    assert report4.domains_skipped == 0
    assert report4.domains[0].status == "error"
    assert json.loads(ex_file.read_text(encoding="utf-8"))["latest_breach"]["Name"] == "BreachV1"
    bn_file = baseline_dir / f"domain_{_domain_hash('brandnew.example')}.json"
    assert json.loads(bn_file.read_text(encoding="utf-8"))["latest_breach"]["Name"] == "BreachV2"

    # 5. Restoring stealer.example (still stamped V1) alongside brandnew.example (V2)
    # and example.com (still V1): skips ONLY brandnew.example and refreshes both V1 domains!
    cfg_restored = MonitorConfig(
        baseline_dir=baseline_dir,
        smart_precheck=True,
        domains=[
            MonitorDomainTarget(domain="example.com"),
            MonitorDomainTarget(domain="brandnew.example"),
            MonitorDomainTarget(domain="stealer.example"),
        ],
    )
    stub5 = _StubHIBPClient(
        domain_breaches={
            "example.com": {"alice": ["Adobe", "BreachV2"]},
            "stealer.example": {"bob": ["Adobe", "BreachV2"]},
        },
        latest_breach=latest_v2,
    )
    report5 = run_monitor(cfg_restored, stub5, save_baselines=True)  # type: ignore[arg-type]
    assert stub5.domain_breach_calls == ["example.com", "stealer.example"]
    assert report5.domains_skipped == 1
    assert report5.new_exposures == 2
    assert json.loads(ex_file.read_text(encoding="utf-8"))["latest_breach"]["Name"] == "BreachV2"
    assert json.loads(st_file.read_text(encoding="utf-8"))["latest_breach"]["Name"] == "BreachV2"

    # 6. get_latest_breach() raising HIBPError falls back gracefully.
    stub_err_latest = _StubHIBPClient(
        domain_breaches={"example.com": {"alice": ["Adobe", "BreachV2"]}},
        latest_breach=HIBPError("Network timeout"),
    )
    cfg_single = MonitorConfig(
        baseline_dir=baseline_dir,
        smart_precheck=True,
        domains=[MonitorDomainTarget(domain="example.com")],
    )
    report_fallback = run_monitor(cfg_single, stub_err_latest)  # type: ignore[arg-type]
    assert stub_err_latest.domain_breach_calls == ["example.com"]
    assert report_fallback.domains_skipped == 0

    # 7. Corrupt domain baseline JSON raises ValueError instead of silently skipping.
    corrupt_dom_file = baseline_dir / f"domain_{_domain_hash('stealer.example')}.json"
    corrupt_dom_file.write_text(json.dumps(["bad"]), encoding="utf-8")
    cfg_corrupt = MonitorConfig(
        baseline_dir=baseline_dir,
        smart_precheck=True,
        domains=[MonitorDomainTarget(domain="stealer.example")],
    )
    stub_corrupt_dom = _StubHIBPClient(
        domain_breaches={"stealer.example": {}},
        latest_breach=latest_v2,
    )
    with pytest.raises(ValueError, match="JSON object"):
        run_monitor(cfg_corrupt, stub_corrupt_dom)  # type: ignore[arg-type]


def test_run_monitor_with_real_hibp_client_type(httpx_mock: Any) -> None:
    httpx_mock.add_response(
        url="https://haveibeenpwned.com/api/v3/breachedaccount/alice%40example.com",
        status_code=404,
    )
    httpx_mock.add_response(
        url="https://haveibeenpwned.com/api/v3/pasteaccount/alice%40example.com",
        status_code=404,
    )
    cfg = MonitorConfig(accounts=[MonitorAccountTarget(email="alice@example.com")])
    with HIBPClient(api_key="test-key") as client:
        report = run_monitor(cfg, client)
    assert report.accounts_checked == 1
    assert report.new_exposures == 0
    assert report.accounts[0].status == "clean"


def test_load_monitor_config_db_path_options_and_validation(tmp_path: Path) -> None:
    assert MonitorConfig().db_path is None

    # Canonical TOML key `monitor.db` (relative path resolved against TOML parent)
    rel_toml = tmp_path / "rel.toml"
    rel_toml.write_text(
        """
[monitor]
db = "state/history.db"

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    rel_cfg = load_monitor_config(rel_toml)
    assert rel_cfg.db_path == tmp_path / "state/history.db"

    # Absolute `monitor.db`
    abs_db = tmp_path / "abs" / "history.db"
    abs_toml = tmp_path / "abs.toml"
    abs_toml.write_text(
        f"""
[monitor]
db = "{abs_db.as_posix()}"

[[domains]]
domain = "example.com"
""".strip(),
        encoding="utf-8",
    )
    abs_cfg = load_monitor_config(abs_toml)
    assert abs_cfg.db_path == abs_db

    # Alternate TOML key `monitor.db_path`
    alt_toml = tmp_path / "alt.toml"
    alt_toml.write_text(
        """
[monitor]
db_path = "alt_history.db"

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    alt_cfg = load_monitor_config(alt_toml)
    assert alt_cfg.db_path == tmp_path / "alt_history.db"

    # Non-string `monitor.db` or `monitor.db_path` raises ValueError
    bad_db_toml = tmp_path / "bad_db.toml"
    bad_db_toml.write_text(
        "[monitor]\ndb = 123\n\n[[accounts]]\nemail = 'alice@example.com'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"monitor\.db must be a string path\."):
        load_monitor_config(bad_db_toml)

    bad_db_path_toml = tmp_path / "bad_db_path.toml"
    bad_db_path_toml.write_text(
        "[monitor]\ndb_path = 456\n\n[[accounts]]\nemail = 'alice@example.com'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"monitor\.db must be a string path\."):
        load_monitor_config(bad_db_path_toml)


def test_run_monitor_without_db_preserves_exclude_unset_contract() -> None:
    cfg = MonitorConfig(accounts=[MonitorAccountTarget(email="alice@example.com")])
    stub = _StubHIBPClient(accounts={"alice@example.com": SearchResult()})

    report = run_monitor(cfg, stub)  # type: ignore[arg-type]
    assert report.resolved_exposures == 0
    assert report.history_summary is None

    dumped = report.model_dump(exclude_unset=True)
    assert "resolved_exposures" not in dumped
    assert "history_summary" not in dumped
    assert "notifications_sent" not in dumped

    serialized = serialize(report)
    assert "resolved_exposures" not in serialized
    assert "history_summary" not in serialized
    assert "notifications_sent" not in serialized


def test_run_monitor_history_tracking_with_baselines_errors_and_precheck(tmp_path: Path) -> None:
    from datetime import UTC, datetime

    baseline_dir = tmp_path / "baselines"
    db_path = tmp_path / "history.db"
    override_db = tmp_path / "override.db"

    cfg = MonitorConfig(
        baseline_dir=baseline_dir,
        db_path=db_path,
        smart_precheck=True,
        accounts=[MonitorAccountTarget(email="Alice@Example.com", include_stealer_logs=True)],
        domains=[
            MonitorDomainTarget(domain="Example.COM", include_stealer_logs=False),
            MonitorDomainTarget(domain="stealer.example", include_stealer_logs=True),
        ],
    )

    latest_v1 = Breach(Name="BreachV1", AddedDate=datetime(2026, 1, 1, tzinfo=UTC))

    # Run 1: initial exposures across all 5 categories
    stub1 = _StubHIBPClient(
        accounts={
            "Alice@Example.com": SearchResult(
                breaches=[Breach(Name="Adobe")],
                pastes=[Paste(Source="Pastebin", Id="p1")],
                stealer_logs=["log.site"],
            )
        },
        domain_breaches={
            "Example.COM": {"bob": ["LinkedIn"]},
            "stealer.example": {"carol": ["Canva"]},
        },
        domain_stealer_logs={
            "stealer.example": {"carol": ["stealer1.test"]},
        },
        latest_breach=latest_v1,
    )
    report1 = run_monitor(cfg, stub1, save_baselines=True)  # type: ignore[arg-type]
    assert report1.new_exposures == 6
    assert report1.resolved_exposures == 0
    assert report1.history_summary is not None
    assert report1.history_summary.total_runs == 1
    assert report1.history_summary.active_exposures == 6
    assert report1.history_summary.new_in_latest_run == 6
    assert report1.history_summary.resolved_in_latest_run == 0
    assert report1.history_summary.remediation_rate == 0.0

    dumped1 = report1.model_dump(exclude_unset=True)
    assert dumped1["resolved_exposures"] == 0
    assert "history_summary" in dumped1

    # Verify formatting works cleanly with history_summary set
    assert "resolved_exposures" in format_output(report1, fmt="json")
    assert "## Monitor Report" in format_output(report1, fmt="markdown")
    assert "<h1>Monitor Report</h1>" in format_output(report1, fmt="html")
    assert "history_summary:" in format_output(report1, fmt="text")

    # Run 2: SAME exposures with baseline_dir + smart_precheck!
    # Baseline diff says 0 new account exposures, and smart_precheck skips domain breach calls,
    # while stealer.example observes a NEW stealer log (`stealer2.test`).
    # NONE of the previously-known exposures may be falsely marked resolved!
    stub2 = _StubHIBPClient(
        accounts={
            "Alice@Example.com": SearchResult(
                breaches=[Breach(Name="Adobe")],
                pastes=[Paste(Source="Pastebin", Id="p1")],
                stealer_logs=["log.site"],
            )
        },
        domain_breaches={},
        domain_stealer_logs={
            "stealer.example": {"carol": ["stealer1.test", "stealer2.test"]},
        },
        latest_breach=latest_v1,
    )
    report2 = run_monitor(cfg, stub2, save_baselines=True)  # type: ignore[arg-type]
    assert report2.domains_skipped == 2
    assert report2.new_exposures == 1  # only stealer2.test
    assert report2.resolved_exposures == 0
    assert report2.history_summary is not None
    assert report2.history_summary.total_runs == 2
    assert report2.history_summary.active_exposures == 7
    assert report2.history_summary.new_in_latest_run == 1
    assert report2.history_summary.resolved_in_latest_run == 0

    with ExposureHistoryStore(db_path) as store:
        alice_records = store.list_exposures(target_type="account", target="alice@example.com")
        assert len(alice_records) == 3
        assert all(rec.times_seen == 2 and rec.resolved_at is None for rec in alice_records)

    # Run 3: transient API errors on account and non-skipped domains MUST NOT resolve active rows
    latest_v2 = Breach(Name="BreachV2", AddedDate=datetime(2026, 2, 1, tzinfo=UTC))
    stub3 = _StubHIBPClient(
        accounts={"Alice@Example.com": HIBPError("API 503")},
        domain_breaches={
            "Example.COM": HIBPError("Domain 503"),
            "stealer.example": {"carol": ["Canva"]},
        },
        domain_stealer_logs={
            "stealer.example": HIBPError("Stealer 503"),
        },
        latest_breach=latest_v2,
    )
    report3 = run_monitor(cfg, stub3, save_baselines=False)  # type: ignore[arg-type]
    assert report3.accounts[0].status == "error"
    assert report3.domains[0].status == "error"
    assert report3.domains[1].status == "error"
    assert report3.resolved_exposures == 0
    assert report3.history_summary is not None
    assert report3.history_summary.active_exposures == 7
    assert report3.history_summary.total_resolved == 0

    # Run 4: genuine remediation (account paste & stealer_log gone; Example.COM clean)
    stub4 = _StubHIBPClient(
        accounts={
            "Alice@Example.com": SearchResult(
                breaches=[Breach(Name="Adobe")],
                pastes=[],
                stealer_logs=[],
            )
        },
        domain_breaches={
            "Example.COM": {},
            "stealer.example": {"carol": ["Canva"]},
        },
        domain_stealer_logs={
            "stealer.example": {"carol": ["stealer1.test", "stealer2.test"]},
        },
        latest_breach=latest_v2,
    )
    report4 = run_monitor(cfg, stub4, save_baselines=True)  # type: ignore[arg-type]
    assert report4.resolved_exposures == 3  # paste p1, log.site, bob:LinkedIn
    assert report4.history_summary is not None
    assert report4.history_summary.active_exposures == 4
    assert report4.history_summary.total_resolved == 3
    assert report4.history_summary.resolved_in_latest_run == 3
    assert report4.history_summary.remediation_rate == 42.9

    # Verify db_path_override takes precedence over config.db_path
    stub_override = _StubHIBPClient(
        accounts={"Alice@Example.com": SearchResult(breaches=[Breach(Name="Adobe")])},
        domain_breaches={"Example.COM": {}, "stealer.example": {}},
        domain_stealer_logs={"stealer.example": {}},
        latest_breach=latest_v2,
    )
    report_override = run_monitor(
        cfg,
        stub_override,  # type: ignore[arg-type]
        db_path_override=override_db,
    )
    assert override_db.is_file()
    assert report_override.history_summary is not None
    assert report_override.history_summary.total_runs == 1
    assert report_override.history_summary.active_exposures == 1

    # Run 5 on original db: previously resolved paste reappears!
    stub5 = _StubHIBPClient(
        accounts={
            "Alice@Example.com": SearchResult(
                breaches=[Breach(Name="Adobe")],
                pastes=[Paste(Source="Pastebin", Id="p1")],
                stealer_logs=[],
            )
        },
        domain_breaches={
            "Example.COM": {},
            "stealer.example": {"carol": ["Canva"]},
        },
        domain_stealer_logs={
            "stealer.example": {"carol": ["stealer1.test", "stealer2.test"]},
        },
        latest_breach=latest_v2,
    )
    report5 = run_monitor(cfg, stub5, save_baselines=True)  # type: ignore[arg-type]
    assert report5.resolved_exposures == 0
    assert report5.history_summary is not None
    assert report5.history_summary.active_exposures == 5
    assert report5.history_summary.total_resolved == 2
    assert report5.history_summary.new_in_latest_run == 1
    with ExposureHistoryStore(db_path) as store:
        paste_rec = next(
            rec
            for rec in store.list_exposures(target_type="account", target="alice@example.com")
            if rec.category == "paste"
        )
        assert paste_rec.resolved_at is None
        assert paste_rec.times_seen == 3


def test_run_monitor_history_reconciliation_respects_queried_scope(tmp_path: Path) -> None:
    from datetime import UTC, date, datetime

    baseline_dir = tmp_path / "baselines"
    db_path = tmp_path / "scoped_history.db"
    latest_v1 = Breach(Name="BreachV1", AddedDate=datetime(2026, 1, 1, tzinfo=UTC))

    # Run 1: full unfiltered monitoring with stealer logs enabled for both account & domain
    cfg_full = MonitorConfig(
        baseline_dir=baseline_dir,
        db_path=db_path,
        smart_precheck=True,
        accounts=[MonitorAccountTarget(email="alice@example.com", include_stealer_logs=True)],
        domains=[MonitorDomainTarget(domain="example.com", include_stealer_logs=True)],
    )
    stub1 = _StubHIBPClient(
        accounts={
            "alice@example.com": SearchResult(
                breaches=[Breach(Name="Adobe")],
                pastes=[Paste(Source="Pastebin", Id="p1")],
                stealer_logs=["evil.test"],
            )
        },
        domain_breaches={"example.com": {"bob": ["LinkedIn"]}},
        domain_stealer_logs={"example.com": {"bob": ["stealer1.test"]}},
        latest_breach=latest_v1,
    )
    report1 = run_monitor(cfg_full, stub1, save_baselines=True)  # type: ignore[arg-type]
    assert report1.history_summary is not None
    assert report1.history_summary.active_exposures == 5

    # Run 2: disable stealer logs AND add a breach filter (since=...) on the account.
    # Neither unqueried stealer logs nor filtered-out breaches may be falsely marked resolved!
    cfg_narrow = MonitorConfig(
        baseline_dir=baseline_dir,
        db_path=db_path,
        smart_precheck=False,
        accounts=[
            MonitorAccountTarget(
                email="alice@example.com",
                include_stealer_logs=False,
                since="2025-01-01",
            )
        ],
        domains=[MonitorDomainTarget(domain="example.com", include_stealer_logs=False)],
    )
    stub2 = _StubHIBPClient(
        accounts={
            "alice@example.com": SearchResult(
                breaches=[Breach(Name="Adobe", BreachDate=date(2013, 10, 4))],
                pastes=[Paste(Source="Pastebin", Id="p1")],
            )
        },
        domain_breaches={"example.com": {"bob": ["LinkedIn"]}},
        latest_breach=latest_v1,
    )
    report2 = run_monitor(cfg_narrow, stub2, save_baselines=False)  # type: ignore[arg-type]
    assert report2.resolved_exposures == 0
    assert report2.history_summary is not None
    assert report2.history_summary.active_exposures == 5

    # Run 3: smart_precheck skips domain breaches while stealer logs ARE queried and cleared.
    # alias_stealer_log resolves cleanly while alias_breach stays active!
    stub3 = _StubHIBPClient(
        accounts={
            "alice@example.com": SearchResult(
                breaches=[Breach(Name="Adobe")],
                pastes=[Paste(Source="Pastebin", Id="p1")],
                stealer_logs=["evil.test"],
            )
        },
        domain_breaches={},
        domain_stealer_logs={"example.com": {}},
        latest_breach=latest_v1,
    )
    report3 = run_monitor(cfg_full, stub3, save_baselines=False)  # type: ignore[arg-type]
    assert report3.domains_skipped == 1
    assert report3.resolved_exposures == 1
    with ExposureHistoryStore(db_path) as store:
        dom_active = store.list_exposures(target_type="domain", target="example.com")
        assert [(r.category, r.identifier) for r in dom_active] == [
            ("alias_breach", "bob:LinkedIn")
        ]


def test_load_monitor_config_expanded_notify_destinations_and_env_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    default_notify = MonitorNotifyConfig()
    assert default_notify.pagerduty_routing_key is None
    assert default_notify.pagerduty_severity == "error"
    assert default_notify.email is None
    assert default_notify.github_issue is None
    redacted_notify = MonitorNotifyConfig(pagerduty_routing_key="secret-pd-key")
    assert "secret-pd-key" not in repr(redacted_notify)

    expected_smtp_cred = "smtp-secret-pass"
    expected_gh_cred = "ghp-secret-val"
    monkeypatch.setenv("PD_ROUTING_KEY", "pd-live-key")
    monkeypatch.setenv("SMTP_USER", "alerts-user")
    monkeypatch.setenv("SMTP_PASS", expected_smtp_cred)
    monkeypatch.setenv("GH_TOKEN", expected_gh_cred)

    toml_path = tmp_path / "expanded.toml"
    toml_path.write_text(
        f"""
[notify]
webhook_url = "{PAGERDUTY_EVENTS_URL}"
format = "pagerduty"
pagerduty_routing_key = "${{PD_ROUTING_KEY}}"
pagerduty_severity = "critical"

[notify.email]
host = "smtp.example.com"
port = 587
from_addr = "alerts@example.com"
to_addrs = ["sec@example.com", "ops@example.com"]
username = "${{SMTP_USER}}"
password = "${{SMTP_PASS}}"
use_tls = true
use_ssl = false

[notify.github_issue]
repo = "acme/security-alerts"
token = "${{GH_TOKEN}}"
labels = ["security", "hibp"]
dedup_title = false

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )

    cfg = load_monitor_config(toml_path)
    assert cfg.notify.webhook_url == PAGERDUTY_EVENTS_URL
    assert cfg.notify.format == "pagerduty"
    assert cfg.notify.pagerduty_routing_key == "pd-live-key"
    assert cfg.notify.pagerduty_severity == "critical"
    assert cfg.notify.email is not None
    assert cfg.notify.email.host == "smtp.example.com"
    assert cfg.notify.email.username == "alerts-user"
    assert cfg.notify.email.password == expected_smtp_cred
    assert cfg.notify.github_issue is not None
    assert cfg.notify.github_issue.repo == "acme/security-alerts"
    assert cfg.notify.github_issue.token == expected_gh_cred
    assert cfg.notify.github_issue.labels == ["security", "hibp"]
    assert cfg.notify.github_issue.dedup_title is False

    # Email config without username/password (optional strings omitted)
    no_auth_toml = tmp_path / "no_auth_email.toml"
    no_auth_toml.write_text(
        """
[notify.email]
host = "localhost"
port = 25
from_addr = "alerts@example.com"
to_addrs = ["sec@example.com"]
use_tls = false

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    no_auth_cfg = load_monitor_config(no_auth_toml)
    assert no_auth_cfg.notify.email is not None
    assert no_auth_cfg.notify.email.username is None
    assert no_auth_cfg.notify.email.password is None

    # Non-string pagerduty_routing_key
    bad_pd_type = tmp_path / "bad_pd.toml"
    bad_pd_type.write_text(
        "[notify]\npagerduty_routing_key = 123\n\n[[accounts]]\nemail = 'a@b.com'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"notify\.pagerduty_routing_key must be a string\."):
        load_monitor_config(bad_pd_type)

    # Missing env var in pagerduty_routing_key
    monkeypatch.delenv("MISSING_PD", raising=False)
    missing_pd = tmp_path / "missing_pd.toml"
    missing_pd.write_text(
        "[notify]\npagerduty_routing_key = '${MISSING_PD}'\n\n[[accounts]]\nemail = 'a@b.com'\n",
        encoding="utf-8",
    )
    with pytest.raises(
        ValueError,
        match=(
            r"Environment variable 'MISSING_PD' referenced in "
            r"notify\.pagerduty_routing_key is not set\."
        ),
    ):
        load_monitor_config(missing_pd)

    # Non-table notify.email
    bad_email_type = tmp_path / "bad_email.toml"
    bad_email_type.write_text(
        "[notify]\nemail = 'invalid'\n\n[[accounts]]\nemail = 'a@b.com'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"\[notify\.email\]"):
        load_monitor_config(bad_email_type)

    # Missing env var in notify.email.username and notify.email.password
    monkeypatch.delenv("MISSING_SMTP_USER", raising=False)
    missing_user = tmp_path / "missing_user.toml"
    missing_user.write_text(
        """
[notify.email]
host = "smtp.example.com"
from_addr = "a@b.com"
to_addrs = ["c@d.com"]
username = "${MISSING_SMTP_USER}"
password = "pw"

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(
        ValueError,
        match=(
            r"Environment variable 'MISSING_SMTP_USER' referenced in "
            r"notify\.email\.username is not set\."
        ),
    ):
        load_monitor_config(missing_user)

    monkeypatch.delenv("MISSING_SMTP_PASS", raising=False)
    missing_pass = tmp_path / "missing_pass.toml"
    missing_pass.write_text(
        """
[notify.email]
host = "smtp.example.com"
from_addr = "a@b.com"
to_addrs = ["c@d.com"]
username = "user"
password = "${MISSING_SMTP_PASS}"

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(
        ValueError,
        match=(
            r"Environment variable 'MISSING_SMTP_PASS' referenced in "
            r"notify\.email\.password is not set\."
        ),
    ):
        load_monitor_config(missing_pass)

    # Non-table notify.github_issue
    bad_gh_type = tmp_path / "bad_gh.toml"
    bad_gh_type.write_text(
        "[notify]\ngithub_issue = 'invalid'\n\n[[accounts]]\nemail = 'a@b.com'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"\[notify\.github_issue\]"):
        load_monitor_config(bad_gh_type)

    # Non-string github_issue.token fails Pydantic validation
    bad_gh_tok = tmp_path / "bad_gh_tok.toml"
    bad_gh_tok.write_text(
        """
[notify.github_issue]
repo = "acme/sec"
token = 999

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"notify\.github_issue\.token"):
        load_monitor_config(bad_gh_tok)

    # Missing env var in notify.github_issue.token
    monkeypatch.delenv("MISSING_GH_TOKEN", raising=False)
    missing_gh = tmp_path / "missing_gh.toml"
    missing_gh.write_text(
        """
[notify.github_issue]
repo = "acme/sec"
token = "${MISSING_GH_TOKEN}"

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(
        ValueError,
        match=(
            r"Environment variable 'MISSING_GH_TOKEN' referenced in "
            r"notify\.github_issue\.token is not set\."
        ),
    ):
        load_monitor_config(missing_gh)


def test_monitor_notify_config_repr_hides_webhook_url() -> None:
    webhook_cred = "WEBHOOKSECRET99"
    notify = MonitorNotifyConfig(webhook_url=f"https://hooks.slack.com/services/{webhook_cred}")
    assert webhook_cred not in repr(notify)
    assert webhook_cred not in str(notify)

    config = MonitorConfig(notify=notify, accounts=[MonitorAccountTarget(email="a@example.com")])
    assert webhook_cred not in repr(config)
    assert webhook_cred not in str(config)
    assert config.notify.webhook_url == f"https://hooks.slack.com/services/{webhook_cred}"


def test_monitor_notify_config_validation_error_hides_input() -> None:
    """Guards ``hide_input_in_errors`` on ``MonitorNotifyConfig`` validated on its own."""
    webhook_cred = "WEBHOOKSECRET99"
    pd_cred = "PDSECRET99"
    with pytest.raises(ValidationError) as exc_info:
        MonitorNotifyConfig.model_validate(
            {
                "webhook_url": f"https://hooks.slack.com/services/{webhook_cred}",
                "pagerduty_routing_key": pd_cred,
                "format": f"not-a-format-{webhook_cred}",
                "pagerduty_severity": pd_cred,
            }
        )
    assert exc_info.value.error_count() == 2
    for rendered in (str(exc_info.value), repr(exc_info.value)):
        assert webhook_cred not in rendered
        assert pd_cred not in rendered


def test_monitor_config_validation_error_hides_input() -> None:
    """Guards ``hide_input_in_errors`` on ``MonitorConfig`` validated on its own."""
    webhook_cred = "WEBHOOKSECRET99"
    with pytest.raises(ValidationError) as exc_info:
        MonitorConfig.model_validate(
            {
                "notify": f"https://hooks.example.test/{webhook_cred}",
                "accounts": [{"email": "alice@example.com"}],
            }
        )
    assert webhook_cred not in str(exc_info.value)
    assert webhook_cred not in repr(exc_info.value)


def test_load_monitor_config_hides_secrets_in_validation_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``load_monitor_config`` rebuilds the error text without input values.

    This guards the loader's own stripping, not ``hide_input_in_errors`` on the models.
    """
    smtp_cred = "SMTPSECRET99"
    gh_cred = "GHSECRET99"
    webhook_cred = "WEBHOOKSECRET99"
    monkeypatch.setenv("SMTP_PASS", smtp_cred)
    monkeypatch.setenv("GH_TOKEN", gh_cred)

    smtp_toml = tmp_path / "smtp_secret.toml"
    smtp_toml.write_text(
        """
[notify.email]
host = "smtp.example.com"
from_addr = "a@b.com"
to_addrs = ["c@d.com"]
password = "${SMTP_PASS}"

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Invalid monitor config") as smtp_exc:
        load_monitor_config(smtp_toml)
    assert smtp_cred not in str(smtp_exc.value)
    assert smtp_cred not in repr(smtp_exc.value)

    gh_toml = tmp_path / "gh_secret.toml"
    gh_toml.write_text(
        """
[notify.github_issue]
token = "${GH_TOKEN}"

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Invalid monitor config") as gh_exc:
        load_monitor_config(gh_toml)
    assert gh_cred not in str(gh_exc.value)
    assert gh_cred not in repr(gh_exc.value)

    webhook_url = f"https://hooks.example.test/{webhook_cred}"
    webhook_toml = tmp_path / "webhook_secret.toml"
    webhook_toml.write_text(
        f"""
[notify]
webhook_url = "{webhook_url}"

[notify.email]
host = "smtp.example.com"
from_addr = "a@b.com"
to_addrs = ["c@d.com"]
password = "${{SMTP_PASS}}"

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Invalid monitor config") as webhook_toml_exc:
        load_monitor_config(webhook_toml)
    assert webhook_cred not in str(webhook_toml_exc.value)
    assert smtp_cred not in str(webhook_toml_exc.value)


def test_load_monitor_config_smtp_cleartext_auth(
    tmp_path: Path,
) -> None:
    rejected = tmp_path / "cleartext_auth.toml"
    rejected.write_text(
        """
[notify.email]
host = "localhost"
port = 25
from_addr = "alerts@example.com"
to_addrs = ["sec@example.com"]
username = "alerts"
password = "smtp-password"
use_tls = false
use_ssl = false

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(
        ValueError,
        match=(
            r"SMTP authentication requires use_tls or use_ssl unless "
            r"allow_insecure_auth is True\."
        ),
    ):
        load_monitor_config(rejected)

    opted_in = tmp_path / "cleartext_auth_opt_in.toml"
    opted_in.write_text(
        """
[notify.email]
host = "localhost"
port = 25
from_addr = "alerts@example.com"
to_addrs = ["sec@example.com"]
username = "alerts"
password = "smtp-password"
use_tls = false
use_ssl = false
allow_insecure_auth = true

[[accounts]]
email = "alice@example.com"
""".strip(),
        encoding="utf-8",
    )
    cfg = load_monitor_config(opted_in)
    assert cfg.notify.email is not None
    assert cfg.notify.email.allow_insecure_auth is True
    assert cfg.notify.email.username == "alerts"


class _MonitorFakeSMTP:
    def __init__(self, host: str, port: int, timeout: float = 30.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sent_messages: list[EmailMessage] = []

    def __enter__(self) -> _MonitorFakeSMTP:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def send_message(self, msg: EmailMessage) -> None:
        self.sent_messages.append(msg)


def test_failed_channel_does_not_block_other_notifications_or_consume_changes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = MonitorConfig(
        baseline_dir=tmp_path,
        notify=MonitorNotifyConfig(
            webhook_url="https://hooks.example.test/alert",
            email=EmailNotifyConfig(host="localhost", from_addr="a@test", to_addrs=["b@test"]),
            github_issue=GitHubIssueNotifyConfig(repo="test/issues", token="test"),
        ),
        accounts=[MonitorAccountTarget(email="ops@example.test")],
    )
    client = _StubHIBPClient(
        accounts={"ops@example.test": SearchResult(breaches=[Breach(Name="Demo")])}
    )
    calls: list[str] = []

    def fail(*args: Any, **kwargs: Any) -> None:
        calls.append("webhook")
        raise HIBPError("webhook failed")

    monkeypatch.setattr("pwned.monitor.send_webhook_notification", fail)
    monkeypatch.setattr(
        "pwned.monitor.send_email_notification", lambda *a, **kw: calls.append("email")
    )
    monkeypatch.setattr(
        "pwned.monitor.send_github_issue_notification", lambda *a, **kw: calls.append("github")
    )
    with pytest.raises(HIBPError, match="webhook failed"):
        run_monitor(cfg, client, save_baselines=True)  # type: ignore[arg-type]
    assert calls == ["webhook", "email", "github"]
    assert not list(tmp_path.glob("account_*.json"))


def test_run_monitor_pagerduty_email_and_github_issue_notifications(
    monkeypatch: pytest.MonkeyPatch,
    httpx_mock: Any,
) -> None:
    smtp_instances: list[_MonitorFakeSMTP] = []

    def fake_smtp(host: str, port: int, timeout: float = 30.0) -> _MonitorFakeSMTP:
        inst = _MonitorFakeSMTP(host, port, timeout=timeout)
        smtp_instances.append(inst)
        return inst

    monkeypatch.setattr(smtplib, "SMTP", fake_smtp)

    pwned_stub = _StubHIBPClient(
        accounts={"alice@example.com": SearchResult(breaches=[Breach(Name="Adobe")])}
    )
    clean_stub = _StubHIBPClient(accounts={"alice@example.com": SearchResult()})

    # 1. PagerDuty webhook only (config key + override): records "webhook" in notifications_sent
    pd_cfg = MonitorConfig(
        notify=MonitorNotifyConfig(
            webhook_url=PAGERDUTY_EVENTS_URL,
            format="pagerduty",
            pagerduty_routing_key="cfg-pd-key",
            pagerduty_severity="critical",
        ),
        accounts=[MonitorAccountTarget(email="alice@example.com")],
    )
    httpx_mock.add_response(url=PAGERDUTY_EVENTS_URL, status_code=202, json={"status": "success"})
    with httpx.Client() as wh_client:
        pd_report = run_monitor(
            pd_cfg,
            pwned_stub,  # type: ignore[arg-type]
            pagerduty_routing_key_override="override-pd-key",
            webhook_client=wh_client,
        )
    assert pd_report.webhook_sent is True
    assert pd_report.notifications_sent == ["webhook"]
    assert pd_report.model_dump(exclude_unset=True)["notifications_sent"] == ["webhook"]
    pd_req = httpx_mock.get_requests()[0]
    pd_body = json.loads(pd_req.content.decode("utf-8"))
    assert pd_body["routing_key"] == "override-pd-key"
    assert pd_body["payload"]["severity"] == "critical"

    # 2. All three channels (webhook + email + github_issue): clean run sends nothing
    email_cfg = EmailNotifyConfig(
        host="localhost",
        port=25,
        from_addr="alerts@example.com",
        to_addrs=["sec@example.com"],
        use_tls=False,
    )
    gh_cfg = GitHubIssueNotifyConfig(
        repo="acme/sec-alerts",
        token="ghp_test_token",
        dedup_title=False,
    )
    all_cfg = MonitorConfig(
        notify=MonitorNotifyConfig(
            webhook_url=PAGERDUTY_EVENTS_URL,
            format="auto",
            pagerduty_routing_key="cfg-pd-key",
            pagerduty_severity="warning",
            email=email_cfg,
            github_issue=gh_cfg,
        ),
        accounts=[MonitorAccountTarget(email="alice@example.com")],
    )
    with httpx.Client() as wh_client:
        clean_all = run_monitor(
            all_cfg,
            clean_stub,  # type: ignore[arg-type]
            webhook_client=wh_client,
        )
    assert clean_all.webhook_sent is False
    assert clean_all.notifications_sent == []
    assert "notifications_sent" in clean_all.model_dump(exclude_unset=True)
    assert smtp_instances == []

    # 3. All three channels on pwned run: webhook + email + github_issue all fire
    gh_issues_url = "https://api.github.com/repos/acme/sec-alerts/issues"
    httpx_mock.add_response(url=PAGERDUTY_EVENTS_URL, status_code=202, json={"status": "success"})
    httpx_mock.add_response(
        url="https://api.github.com/repos/acme/sec-alerts",
        json={"private": True},
        is_reusable=True,
    )
    httpx_mock.add_response(
        method="POST",
        url=gh_issues_url,
        status_code=201,
        json={"number": 11, "html_url": "https://github.com/acme/sec-alerts/issues/11"},
    )
    with httpx.Client() as wh_client:
        pwned_all = run_monitor(
            all_cfg,
            pwned_stub,  # type: ignore[arg-type]
            webhook_client=wh_client,
        )
        assert not wh_client.is_closed
    assert pwned_all.webhook_sent is True
    assert pwned_all.notifications_sent == ["webhook", "email", "github_issue"]
    assert len(smtp_instances) == 1
    assert smtp_instances[0].sent_messages[0]["Subject"] == "pwned Monitor Alert"
    gh_req = httpx_mock.get_requests()[-1]
    assert str(gh_req.url) == gh_issues_url
    gh_body = json.loads(gh_req.content.decode("utf-8"))
    assert gh_body["title"] == "pwned Monitor Alert"
    assert "## Monitor Report" in gh_body["body"]

    # 4. Email only (no webhook, no github_issue) on pwned run
    email_only_cfg = MonitorConfig(
        notify=MonitorNotifyConfig(email=email_cfg),
        accounts=[MonitorAccountTarget(email="alice@example.com")],
    )
    email_only_report = run_monitor(email_only_cfg, pwned_stub)  # type: ignore[arg-type]
    assert email_only_report.webhook_sent is False
    assert email_only_report.notifications_sent == ["email"]

    # 5. GitHub issue only (no webhook, no email) on pwned run
    gh_only_cfg = MonitorConfig(
        notify=MonitorNotifyConfig(github_issue=gh_cfg),
        accounts=[MonitorAccountTarget(email="alice@example.com")],
    )
    httpx_mock.add_response(
        method="POST",
        url=gh_issues_url,
        status_code=201,
        json={"number": 12, "html_url": "https://github.com/acme/sec-alerts/issues/12"},
    )
    gh_only_report = run_monitor(gh_only_cfg, pwned_stub)  # type: ignore[arg-type]
    assert gh_only_report.webhook_sent is False
    assert gh_only_report.notifications_sent == ["github_issue"]


def _assert_history_unlocked(db: Path) -> None:
    """Fail immediately if another connection cannot start a write transaction."""
    with closing(sqlite3.connect(db, timeout=0)) as probe:
        probe.execute("BEGIN IMMEDIATE")
        probe.rollback()


def _account_config(db: Path, email: str = "alice@example.com", **kwargs: Any) -> MonitorConfig:
    return MonitorConfig(db_path=db, accounts=[MonitorAccountTarget(email=email)], **kwargs)


def _client_finding(*names: str) -> Mock:
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = SearchResult(breaches=[Breach(Name=n) for n in names])
    return client


def test_history_is_not_write_locked_during_notification_and_on_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, httpx_mock: HTTPXMock
) -> None:
    db = tmp_path / "history.db"
    cfg = _account_config(
        db, notify=MonitorNotifyConfig(webhook_url="https://hooks.example.test/alert")
    )
    seen: list[str] = []

    def webhook(*args: Any, **kwargs: Any) -> bool:
        _assert_history_unlocked(db)
        seen.append("webhook")
        return True

    def on_report(report: MonitorReport) -> None:
        _assert_history_unlocked(db)
        seen.append("on_report")

    monkeypatch.setattr("pwned.monitor.send_webhook_notification", webhook)
    run_monitor(cfg, _client_finding("Adobe"), on_report=on_report)
    assert seen == ["webhook", "on_report"]
    with ExposureHistoryStore(db) as store:
        assert store.latest_run_id() == 1


def test_notifications_carry_previewed_resolution_and_history_summary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, httpx_mock: HTTPXMock
) -> None:
    db = tmp_path / "history.db"
    cfg = _account_config(
        db, notify=MonitorNotifyConfig(webhook_url="https://hooks.example.test/alert")
    )
    monkeypatch.setattr("pwned.monitor.send_webhook_notification", lambda *a, **kw: True)
    run_monitor(cfg, _client_finding("Adobe"))

    clean = Mock(spec=HIBPClient)
    clean.search_account.return_value = SearchResult(breaches=[Breach(Name="Other")])
    webhook_reports: list[MonitorReport] = []
    callback_reports: list[MonitorReport] = []

    def assert_only_the_first_run_is_committed() -> None:
        # A separate connection sees committed state only.
        with ExposureHistoryStore(db) as other:
            assert other.latest_run_id() == 1
            assert other.get_trend_summary().total_runs == 1
            assert [e.identifier for e in other.list_exposures()] == ["Adobe"]

    def webhook(url: str, report: MonitorReport, **kwargs: Any) -> bool:
        assert_only_the_first_run_is_committed()
        webhook_reports.append(report)
        return True

    def on_report(report: MonitorReport) -> None:
        assert_only_the_first_run_is_committed()
        callback_reports.append(report)

    monkeypatch.setattr("pwned.monitor.send_webhook_notification", webhook)
    assert_only_the_first_run_is_committed()
    final = run_monitor(cfg, clean, on_report=on_report)

    assert len(webhook_reports) == len(callback_reports) == 1
    for report in (webhook_reports[0], callback_reports[0], final):
        assert report.resolved_exposures == 1
        assert report.history_summary is not None
        assert report.history_summary.total_runs == 2
        assert report.history_summary.resolved_in_latest_run == 1
        assert report.history_summary.new_in_latest_run == 1
    with ExposureHistoryStore(db) as store:
        assert store.latest_run_id() == 2
        committed = store.get_trend_summary()
    assert committed == final.history_summary


def test_conflicting_run_during_notification_blocks_commit_and_baselines(tmp_path: Path) -> None:
    db = tmp_path / "history.db"
    baselines = tmp_path / "baselines"
    cfg = _account_config(db, baseline_dir=baselines)
    rival_cfg = _account_config(db)
    mine = _client_finding("Adobe")
    rival = _client_finding("Other")

    def conflicting(report: MonitorReport) -> None:
        _assert_history_unlocked(db)
        assert run_monitor(rival_cfg, rival).new_exposures == 1

    with pytest.raises(OSError, match="Monitor history changed"):
        run_monitor(cfg, mine, save_baselines=True, on_report=conflicting)

    with ExposureHistoryStore(db) as store:
        assert store.get_trend_summary().total_runs == 1
        assert [e.identifier for e in store.list_exposures()] == ["Other"]
    assert not list(baselines.glob("account_*.json"))

    # Nothing was consumed, so the next run reports the exposure again.
    retry = run_monitor(cfg, mine, save_baselines=True)
    assert retry.new_exposures == 1
    assert list(baselines.glob("account_*.json"))


def test_run_for_a_different_target_during_notification_does_not_block_commit(
    tmp_path: Path,
) -> None:
    db = tmp_path / "history.db"
    cfg = _account_config(db)
    other_cfg = _account_config(db, "bob@example.com")
    other = _client_finding("Other")

    def concurrent(report: MonitorReport) -> None:
        _assert_history_unlocked(db)
        run_monitor(other_cfg, other)

    report = run_monitor(cfg, _client_finding("Adobe"), on_report=concurrent)
    assert report.new_exposures == 1
    with ExposureHistoryStore(db) as store:
        assert store.get_trend_summary().total_runs == 2
        assert {e.target for e in store.list_exposures()} == {
            "alice@example.com",
            "bob@example.com",
        }


def test_failed_webhook_leaves_history_uncommitted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, httpx_mock: HTTPXMock
) -> None:
    db = tmp_path / "history.db"
    cfg = _account_config(
        db, notify=MonitorNotifyConfig(webhook_url="https://hooks.example.test/alert")
    )

    def fail(*args: Any, **kwargs: Any) -> None:
        _assert_history_unlocked(db)
        raise HIBPError("webhook failed")

    monkeypatch.setattr("pwned.monitor.send_webhook_notification", fail)
    deliver = Mock()
    with pytest.raises(HIBPError, match="webhook failed"):
        run_monitor(cfg, _client_finding("Adobe"), on_report=deliver)
    deliver.assert_not_called()
    with ExposureHistoryStore(db) as store:
        assert store.latest_run_id() == 0
        assert store.list_exposures(include_resolved=True) == []


def test_history_only_run_rejects_baseline_published_during_on_report(tmp_path: Path) -> None:
    db = tmp_path / "history.db"
    config = MonitorConfig(
        baseline_dir=tmp_path / "state",
        db_path=db,
        accounts=[MonitorAccountTarget(email="alice@example.com")],
    )
    client = _client_finding("Demo")

    def publish_files(report: MonitorReport) -> None:
        run_monitor(config.model_copy(update={"db_path": None}), client, save_baselines=True)

    with pytest.raises(OSError, match="baseline changed"):
        run_monitor(config, client, on_report=publish_files)
    with ExposureHistoryStore(db) as store:
        assert store.get_trend_summary().total_runs == 0


def test_history_only_run_rejects_baseline_published_during_commit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = tmp_path / "history.db"
    config = MonitorConfig(
        baseline_dir=tmp_path / "state",
        db_path=db,
        accounts=[MonitorAccountTarget(email="alice@example.com")],
    )
    client = _client_finding("Demo")
    record = ExposureHistoryStore.record_snapshot
    calls: list[int] = []

    def record_then_publish(store: ExposureHistoryStore, **kwargs: Any) -> Any:
        calls.append(1)
        result = record(store, **kwargs)
        if len(calls) == 2:
            files_only = config.model_copy(update={"db_path": None})
            run_monitor(files_only, client, save_baselines=True)
        return result

    monkeypatch.setattr(ExposureHistoryStore, "record_snapshot", record_then_publish)
    deliver = Mock()
    with pytest.raises(OSError, match="baseline changed"):
        run_monitor(config, client, on_report=deliver)
    deliver.assert_called_once()
    assert len(calls) == 2
    with ExposureHistoryStore(db) as store:
        assert store.get_trend_summary().total_runs == 0


def test_committed_snapshot_uses_the_timestamp_taken_before_notification(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = tmp_path / "history.db"
    issued: list[datetime] = []
    issued_before_notification: list[datetime] = []

    class _Clock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> _Clock:
            # Every reading differs, so the committed value names the call it came from.
            issued.append(datetime(2020, 1, 1, 0, len(issued), tzinfo=UTC))
            return issued[-1]  # type: ignore[return-value]

    def webhook(*args: Any, **kwargs: Any) -> bool:
        issued_before_notification.extend(issued)
        return True

    cfg = _account_config(
        db, notify=MonitorNotifyConfig(webhook_url="https://hooks.example.test/alert")
    )
    monkeypatch.setattr(monitor_module, "datetime", _Clock)
    monkeypatch.setattr(monitor_module, "send_webhook_notification", webhook)
    run_monitor(cfg, _client_finding("Adobe"))
    assert issued_before_notification
    with ExposureHistoryStore(db) as store:
        committed = store.list_exposures()[0].first_seen_at
    assert committed in [reading.isoformat() for reading in issued_before_notification]


def test_failed_on_report_leaves_history_uncommitted(tmp_path: Path) -> None:
    db = tmp_path / "history.db"

    def fail(report: MonitorReport) -> None:
        _assert_history_unlocked(db)
        raise RuntimeError("callback failed")

    with pytest.raises(RuntimeError, match="callback failed"):
        run_monitor(_account_config(db), _client_finding("Adobe"), on_report=fail)
    with ExposureHistoryStore(db) as store:
        assert store.latest_run_id() == 0


def test_malformed_account_baseline_error_names_the_file(tmp_path: Path) -> None:
    config = MonitorConfig(
        baseline_dir=tmp_path, accounts=[MonitorAccountTarget(email="alice@example.com")]
    )
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = SearchResult(breaches=[Breach(Name="Demo")])
    run_monitor(config, client, save_baselines=True)
    (path,) = tmp_path.glob("account_*_pastes.json")
    path.write_text(json.dumps({"pastes": {"Source": "Demo"}}))
    with pytest.raises(BaselineError, match=f"Baseline pastes in {re.escape(str(path))} "):
        run_monitor(config, client)


@pytest.mark.parametrize(
    "value", [{}, "", 0, False, None], ids=["dict", "str", "zero", "false", "null"]
)
def test_falsey_malformed_account_baseline_field_fails_closed(tmp_path: Path, value: Any) -> None:
    config = MonitorConfig(
        baseline_dir=tmp_path, accounts=[MonitorAccountTarget(email="alice@example.com")]
    )
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = SearchResult(breaches=[Breach(Name="Demo")])
    run_monitor(config, client, save_baselines=True)
    (path,) = tmp_path.glob("account_*_pastes.json")
    path.write_text(json.dumps({"pastes": value}))
    with pytest.raises(BaselineError, match=f"Baseline pastes in {re.escape(str(path))} "):
        run_monitor(config, client)


@pytest.mark.parametrize(
    ("snapshot", "message"),
    [
        pytest.param([], "Baseline domain snapshot in {path} must", id="not-an-object"),
        pytest.param(
            {"breaches": {"ops": "Adobe"}},
            "Invalid baseline {path}: Baseline breaches for each alias",
            id="alias-not-an-array",
        ),
    ],
)
def test_malformed_domain_baseline_error_names_the_file(
    tmp_path: Path, snapshot: Any, message: str
) -> None:
    target = MonitorDomainTarget(domain="example.com")
    path = tmp_path / f"domain_{_domain_hash(target.domain)}.json"
    save_baseline(path, snapshot)
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {"ops": ["Adobe"]}
    config = MonitorConfig(baseline_dir=tmp_path, domains=[target])
    with pytest.raises(BaselineError, match=re.escape(message.format(path=path))):
        run_monitor(config, client)


def test_malformed_legacy_account_baseline_error_names_the_file(tmp_path: Path) -> None:
    target = MonitorAccountTarget(email="alice@example.com")
    legacy = tmp_path / f"account_{_account_hash(target.email)}.json"
    save_baseline(legacy, {"breaches": [], "pastes": {"Source": "Demo"}})
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = SearchResult(breaches=[Breach(Name="Demo")])
    config = MonitorConfig(baseline_dir=tmp_path, accounts=[target])
    with pytest.raises(BaselineError, match=f"Baseline pastes in {re.escape(str(legacy))} "):
        run_monitor(config, client)


def test_account_baseline_missing_field_counts_as_nothing_seen(tmp_path: Path) -> None:
    config = MonitorConfig(
        baseline_dir=tmp_path, accounts=[MonitorAccountTarget(email="alice@example.com")]
    )
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = SearchResult(breaches=[Breach(Name="Demo")])
    run_monitor(config, client, save_baselines=True)
    (path,) = tmp_path.glob("account_*_pastes.json")
    path.write_text("{}")
    assert run_monitor(config, client).new_exposures == 0


@pytest.mark.parametrize("invalid", [None, {}, False, 0, ""])
def test_domain_alias_requires_array(tmp_path: Path, invalid: Any) -> None:
    target = MonitorDomainTarget(domain="example.com")
    path = tmp_path / f"domain_{_domain_hash(target.domain)}.json"
    save_baseline(path, {"breaches": {"ops": invalid}})
    original = path.read_bytes()
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {"ops": ["Adobe"]}
    config = MonitorConfig(baseline_dir=tmp_path, domains=[target])
    with pytest.raises(BaselineError, match=path.name):
        run_monitor(config, client, save_baselines=True)
    assert path.read_bytes() == original


def test_domain_null_breaches_fails_closed(tmp_path: Path) -> None:
    target = MonitorDomainTarget(domain="example.com")
    path = tmp_path / f"domain_{_domain_hash(target.domain)}.json"
    save_baseline(path, {"breaches": None})
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {"ops": ["Adobe"]}
    with pytest.raises(BaselineError, match=path.name):
        run_monitor(
            MonitorConfig(baseline_dir=tmp_path, domains=[target]), client, save_baselines=True
        )
    assert json.loads(path.read_text()) == {"breaches": None}


def test_domain_breach_only_preserves_unused_damaged_logs(tmp_path: Path) -> None:
    target = MonitorDomainTarget(domain="example.com")
    path = tmp_path / f"domain_{_domain_hash(target.domain)}.json"
    save_baseline(path, {"breaches": {}, "stealer_logs": "damaged"})
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {"ops": ["Adobe"]}
    config = MonitorConfig(baseline_dir=tmp_path, domains=[target])
    assert run_monitor(config, client, save_baselines=True).new_exposures == 1
    assert json.loads(path.read_text())["stealer_logs"] == "damaged"
    config = MonitorConfig(
        baseline_dir=tmp_path,
        domains=[MonitorDomainTarget(domain=target.domain, include_stealer_logs=True)],
    )
    client.get_stealer_logs_by_email_domain.return_value = {}
    with pytest.raises(BaselineError, match=path.name):
        run_monitor(config, client)


def _unchanged_domain(
    tmp_path: Path, snapshot: dict[str, Any], *, logs: bool = True
) -> tuple[MonitorConfig, Mock, Path]:
    """A saved marker matching the latest breach, so the domain takes the pre-check shortcut."""
    target = MonitorDomainTarget(domain="example.com", include_stealer_logs=logs)
    path = tmp_path / f"domain_{_domain_hash(target.domain)}.json"
    marker = {"Name": "Latest", "AddedDate": None, "ModifiedDate": None}
    save_baseline(path, {**snapshot, "latest_breach": marker})
    client = Mock(spec=HIBPClient)
    client.get_latest_breach.return_value = Breach(Name="Latest")
    client.get_stealer_logs_by_email_domain.return_value = {"ops": ["new.example"]}
    config = MonitorConfig(baseline_dir=tmp_path, domains=[target], smart_precheck=True)
    return config, client, path


@pytest.mark.parametrize(
    "breaches",
    [None, "damaged", ["Adobe"], {"ops": "Adobe"}, {"ops": ["Adobe"], "dev": {}}],
)
def test_domain_precheck_rejects_damaged_breaches(tmp_path: Path, breaches: Any) -> None:
    config, client, path = _unchanged_domain(tmp_path, {"breaches": breaches})
    original = path.read_bytes()
    with pytest.raises(BaselineError, match=re.escape(str(path))):
        run_monitor(config, client, save_baselines=True)
    assert path.read_bytes() == original
    client.get_stealer_logs_by_email_domain.assert_not_called()


@pytest.mark.parametrize(
    ("snapshot", "kept"),
    [
        ({}, {}),
        ({"stealer_logs": None}, {}),
        ({"breaches": {"ops": ["Adobe", 1, {}]}}, {"ops": ["Adobe", 1, {}]}),
    ],
)
def test_domain_precheck_accepts_snapshots_the_full_check_accepts(
    tmp_path: Path, snapshot: dict[str, Any], kept: dict[str, Any]
) -> None:
    config, client, path = _unchanged_domain(tmp_path, snapshot)
    report = run_monitor(config, client, save_baselines=True)
    assert report.domains_skipped == 1
    assert report.domains[0].new_stealer_logs == {"ops": ["new.example"]}
    assert json.loads(path.read_text())["breaches"] == kept


def test_domain_precheck_without_logs_ignores_unused_damaged_breaches(tmp_path: Path) -> None:
    config, client, path = _unchanged_domain(tmp_path, {"breaches": "damaged"}, logs=False)
    original = path.read_bytes()
    assert run_monitor(config, client, save_baselines=True).domains[0].status == "clean"
    assert path.read_bytes() == original


def test_repeated_precheck_keeps_first_domain_version(tmp_path: Path) -> None:
    target = MonitorDomainTarget(domain="example.com", include_stealer_logs=True)
    path = tmp_path / f"domain_{_domain_hash(target.domain)}.json"
    client = Mock(spec=HIBPClient)
    client.get_latest_breach.return_value = Breach(Name="Latest")
    client.get_domain_breaches.return_value = {}
    client.get_stealer_logs_by_email_domain.return_value = {}
    config = MonitorConfig(baseline_dir=tmp_path, domains=[target, target], smart_precheck=True)
    run_monitor(config, client, save_baselines=True)
    replacement = {**json.loads(path.read_text()), "stealer_logs": {"ops": ["new"]}}

    def replace_once(domain: str) -> dict[str, list[str]]:
        client.get_stealer_logs_by_email_domain.side_effect = None
        save_baseline(path, replacement)
        return {}

    client.get_stealer_logs_by_email_domain.side_effect = replace_once
    with pytest.raises(OSError, match="baseline changed"):
        run_monitor(config, client, save_baselines=True)
    assert json.loads(path.read_text()) == replacement


@pytest.mark.parametrize("since", ["2025-02-29", "not-a-date", ""])
def test_invalid_since_is_reported_during_config_loading(tmp_path: Path, since: str) -> None:
    path = tmp_path / "dates.toml"
    path.write_text(f'[[accounts]]\nemail = "alice@example.com"\nsince = "{since}"\n')
    with pytest.raises(ValueError, match=r"dates\.toml.*accounts\.0\.since"):
        load_monitor_config(path)


def test_config_error_uses_only_error_fields_in_every_pydantic_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """pydantic 2.3's ``errors()`` has no ``include_input`` argument; call it with none."""

    class OldValidationError(Exception):
        def errors(self) -> list[dict[str, Any]]:
            return [
                {
                    "type": "value_error",
                    "loc": ("notify", "email"),
                    "msg": "Value error, bad pair",
                    "input": {"password": "sentinel-secret"},
                    "ctx": {"error": ValueError("sentinel-secret")},
                    "url": "https://errors.pydantic.dev/2.3/v/value_error",
                },
                {"type": "missing", "loc": (), "msg": "Field required", "input": "sentinel-secret"},
            ]

    monkeypatch.setattr(monitor_module, "ValidationError", OldValidationError)
    monkeypatch.setattr(MonitorConfig, "model_validate", Mock(side_effect=OldValidationError()))
    path = tmp_path / "old.toml"
    path.write_text('[[accounts]]\nemail = "alice@example.com"\n')
    with pytest.raises(ValueError) as excinfo:
        load_monitor_config(path)
    assert str(excinfo.value) == (
        f"Invalid monitor config in {path}: "
        "notify.email: Value error, bad pair; config: Field required"
    )
    assert excinfo.value.__suppress_context__ is True


def test_config_error_does_not_echo_expanded_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PWNED_TEST_SMTP_PASSWORD", "sentinel-smtp-password")
    path = tmp_path / "secret.toml"
    path.write_text(
        "[notify.email]\n"
        'host = "smtp.example.com"\n'
        'from_addr = "alerts@example.com"\n'
        'to_addrs = ["sec@example.com"]\n'
        'password = "${PWNED_TEST_SMTP_PASSWORD}"\n'
        "[[accounts]]\n"
        'email = "a@b.com"\n'
    )
    with pytest.raises(ValueError) as excinfo:
        load_monitor_config(path)
    message = str(excinfo.value)
    assert "sentinel-smtp-password" not in message
    assert message == (
        f"Invalid monitor config in {path}: notify.email: "
        "Value error, Both username and password must be provided together for SMTP auth."
    )


def test_log_migration_skips_breach_only_snapshot_of_failed_sibling(tmp_path: Path) -> None:
    first = MonitorAccountTarget(email="alice@example.com", domain="one.example")
    second = first.model_copy(update={"domain": "two.example"})
    config = MonitorConfig(baseline_dir=tmp_path, accounts=[first, second])
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = SearchResult()
    run_monitor(config, client, save_baselines=True)

    scope = first.model_dump_json(exclude={"truncate", "include_stealer_logs"})
    path = tmp_path / f"account_{_account_hash(first.email)}_{_account_hash(scope)}.json"
    path.write_text("{")
    enabled = second.model_copy(update={"include_stealer_logs": True})
    config = config.model_copy(update={"accounts": [first, enabled]})
    client.search_account.side_effect = [HIBPError("offline"), SearchResult(stealer_logs=["new"])]
    report = run_monitor(config, client, save_baselines=True)
    assert report.accounts[0].status == "error"
    assert report.accounts[1].new_stealer_logs == ["new"]
    assert path.read_text() == "{"


def test_run_monitor_history_separates_failed_lookups_from_checked(tmp_path: Path) -> None:
    db_path = tmp_path / "history.sqlite3"
    cfg = MonitorConfig(
        db_path=db_path,
        accounts=[
            MonitorAccountTarget(email="ok@example.com"),
            MonitorAccountTarget(email="down@example.com"),
        ],
        domains=[MonitorDomainTarget(domain="down.example")],
    )
    stub = _StubHIBPClient(
        accounts={"ok@example.com": SearchResult(), "down@example.com": HIBPError("API down")},
        domain_breaches={"down.example": HIBPError("API down")},
    )

    run_monitor(cfg, stub)  # type: ignore[arg-type]

    with closing(sqlite3.connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT accounts_checked, accounts_failed, domains_checked, domains_failed "
            "FROM monitor_runs"
        ).fetchall()
    assert rows == [(1, 1, 0, 1)]
