"""Cross-command regressions using the public Click entry point."""

import csv
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from click.testing import CliRunner
from pytest_httpx import HTTPXMock

from pwned.audit import load_custom_wordlist
from pwned.cli import cli
from pwned.history import ExposureHistoryStore

EMAIL = "ops@example.test"
ACCOUNT = ["account", EMAIL]
BATCH = ["account", "--stdin", "--rpm", "10"]
DOMAIN = ["domain", "example.test"]
MONITOR = '[[domains]]\ndomain = "example.test"\n'


@pytest.fixture(autouse=True)
def credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HIBP_API_KEY", "0" * 32)


@pytest.fixture
def api(httpx_mock: HTTPXMock) -> HTTPXMock:
    def get(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if "/breacheddomain/" in path:
            return httpx.Response(200, json={"ops": ["Demo"]})
        if "/pasteaccount/" in path:
            return httpx.Response(404)
        if path.endswith("/breaches"):
            return httpx.Response(200, json=[{"Name": "Demo"}])
        assert "/breachedaccount/" in path
        params = request.url.params
        record: dict[str, object] = {"Name": params.get("domain", "Demo")}
        if params.get("truncateResponse") == "false":
            record.update(IsVerified=True, DataClasses=["Passwords"], BreachDate="2026-01-01")
        return httpx.Response(200, json=[record])

    httpx_mock.add_callback(get, method="GET", is_reusable=True)
    return httpx_mock


@pytest.mark.parametrize(
    "args",
    [
        [*ACCOUNT, "--verified-only"],
        [*ACCOUNT, "--since", "2025-01-01"],
        [*ACCOUNT, "--data-class", "Passwords"],
        [*ACCOUNT, "--exclude-retired"],
        [*ACCOUNT, "--sort", "date"],
        [*ACCOUNT, "--sort", "pwn-count"],
        ["monitor"],
    ],
)
def test_account_metadata_requested_for_filters(
    cli_runner: CliRunner, api: HTTPXMock, args: list[str]
) -> None:
    Path("pwned.toml").write_text(f'[[accounts]]\nemail = "{EMAIL}"\nverified_only = true\n')
    result = cli_runner.invoke(cli, [*args, "--json", "--fail-if-pwned"])
    assert result.exit_code == 8, result.output
    assert api.get_requests()[0].url.params.get("truncateResponse") == "false"


@pytest.mark.parametrize("args", [ACCOUNT, BATCH, DOMAIN, ["search", EMAIL]])
def test_same_file_baseline_reports_change_once(
    cli_runner: CliRunner, api: HTTPXMock, args: list[str]
) -> None:
    Path("prev.json").write_text("[]" if args[0] == "account" else "{}")
    flags = ["--baseline", "prev.json", "--save-baseline", "prev.json", "--fail-if-pwned"]
    for expected in (8, 0):
        result = cli_runner.invoke(cli, args + flags, input=EMAIL + "\n")
        assert result.exit_code == expected, result.output


@pytest.mark.parametrize("options", [[], ["--format", "text"], ["--no-cache"]])
def test_monitor_explicit_defaults_override_toml(
    cli_runner: CliRunner, api: HTTPXMock, options: list[str]
) -> None:
    Path("pwned.toml").write_text('[monitor]\nformat = "json"\ncache = true\n' + MONITOR)
    with patch("pwned.cli_commands.ResponseCache") as cache:
        result = cli_runner.invoke(cli, ["monitor", *options])
    assert result.exit_code == 0, result.output
    assert cache.call_count == (0 if "--no-cache" in options else 1)
    if "--format" in options:
        assert "new_exposures: 1" in result.stdout
    else:
        assert json.loads(result.stdout)["new_exposures"] == 1


def test_monitor_keeps_account_scopes_separate(cli_runner: CliRunner, api: HTTPXMock) -> None:
    Path("pwned.toml").write_text(
        '[monitor]\nbaseline_dir = "snapshots"\n'
        + "".join(f'[[accounts]]\nemail = "{EMAIL}"\ndomain = "{d}.test"\n' for d in ("a", "b"))
    )
    for expected in (2, 0):
        result = cli_runner.invoke(cli, ["monitor", "--save-baselines", "--json"])
        assert result.exit_code == 0
        assert json.loads(result.stdout)["new_exposures"] == expected


@pytest.mark.parametrize(
    "setting",
    [
        "verified_only = true",
        'domain = "one.test"',
        "include_unverified = false",
        'data_class = "Passwords"',
        'since = "2025-01-01"',
        "exclude_retired = true",
    ],
)
def test_monitor_alerts_when_a_resolved_breach_returns_under_a_filter(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, setting: str
) -> None:
    httpx_mock.add_response(method="POST", status_code=200, is_reusable=True)
    args = [
        "monitor",
        "--save-baselines",
        "--json",
        "--fail-if-pwned",
        "--notify-webhook",
        "https://hooks.example.test/events",
    ]
    breach = {
        "Name": "Demo",
        "Domain": "one.test",
        "IsVerified": True,
        "DataClasses": ["Passwords"],
        "BreachDate": "2026-01-01",
    }
    for scope, present, alert in [
        (setting, True, True),
        ("", False, False),
        (setting, True, True),
        (setting, True, False),
    ]:
        Path("pwned.toml").write_text(
            '[monitor]\nbaseline_dir = "snapshots"\ndb = "history.db"\n'
            f'[[accounts]]\nemail = "{EMAIL}"\n{scope}\n'
        )
        httpx_mock.add_response(method="GET", json=[breach] if present else [])
        httpx_mock.add_response(method="GET", json=[])
        result = cli_runner.invoke(cli, args)
        report = json.loads(result.stdout)
        assert report["history_summary"]["new_in_latest_run"] == int(alert)
        assert report["resolved_exposures"] == int(not present)
        assert report["accounts"][0]["new_breaches"] == (["Demo"] if alert else [])
        assert result.exit_code == (8 if alert else 0)
        assert report["webhook_sent"] is alert
    assert len(httpx_mock.get_requests(method="POST")) == 2


@pytest.mark.parametrize("category", ["breach", "paste"])
@pytest.mark.parametrize("resolved", [True, False], ids=["returning", "unchanged"])
def test_monitor_toggling_logs_keeps_breach_and_paste_history(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, category: str, resolved: bool
) -> None:
    httpx_mock.add_response(method="POST", status_code=200, is_reusable=True)
    args = [
        "monitor",
        "--save-baselines",
        "--json",
        "--fail-if-pwned",
        "--notify-webhook",
        "https://hooks.example.test/events",
    ]
    for run, include_logs in enumerate((False, True, False)):
        Path("pwned.toml").write_text(
            '[monitor]\nbaseline_dir = "snapshots"\ndb = "history.db"\n'
            f'[[accounts]]\nemail = "{EMAIL}"\ninclude_stealer_logs = {str(include_logs).lower()}\n'
        )
        found = not (include_logs and resolved)
        breaches = [{"Name": "Demo"}] if found and category == "breach" else []
        pastes = [{"Source": "Example", "Id": "1"}] if found and category == "paste" else []
        httpx_mock.add_response(method="GET", json=breaches)
        httpx_mock.add_response(method="GET", json=pastes)
        if include_logs:
            httpx_mock.add_response(method="GET", json=[])
        result = cli_runner.invoke(cli, args)
        report = json.loads(result.stdout)
        alert = run == 0 or (run == 2 and resolved)
        assert result.exit_code == (8 if alert else 0), result.output
        assert (
            report["new_exposures"] == report["history_summary"]["new_in_latest_run"] == int(alert)
        )
        assert report["webhook_sent"] is alert
    assert len(httpx_mock.get_requests(method="POST")) == (2 if resolved else 1)


@pytest.mark.parametrize("args", [ACCOUNT, BATCH, DOMAIN])
def test_pagerduty_routing_key(
    cli_runner: CliRunner, api: HTTPXMock, args: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PAGERDUTY_ROUTING_KEY", "test-only")
    url = "https://events.pagerduty.com/v2/enqueue"
    api.add_response(method="POST", url=url, status_code=202, is_optional=True)
    result = cli_runner.invoke(cli, [*args, "--notify-webhook", url], input=EMAIL + "\n")
    assert result.exit_code == 0, result.output
    assert json.loads(api.get_requests(method="POST")[0].content)["routing_key"] == "test-only"


@pytest.mark.parametrize("args", [["monitor"], ["cache", "clear"], ["completion", "zsh"]])
def test_global_outfile(cli_runner: CliRunner, httpx_mock: HTTPXMock, args: list[str]) -> None:
    if args == ["monitor"]:
        Path("pwned.toml").write_text('[monitor]\nformat = "json"\n' + MONITOR)
        httpx_mock.add_response(json={"ops": ["Demo"]})
    result = cli_runner.invoke(cli, [*args, "--outfile", "report"])
    assert result.exit_code == 0 and not result.stdout
    text = Path("report").read_text()
    assert text
    if args == ["monitor"]:
        assert json.loads(text)["new_exposures"] == 1


@pytest.mark.parametrize("args", [["account-range", "ABCDEF"], ["monitor"]])
def test_response_schema_error_is_not_usage(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, args: list[str]
) -> None:
    Path("pwned.toml").write_text(MONITOR)
    httpx_mock.add_response(json=[{"Name": "wrong shape"}])
    assert cli_runner.invoke(cli, args).exit_code == 1


def test_monitor_invalid_baseline_is_file_error(cli_runner: CliRunner, api: HTTPXMock) -> None:
    Path("pwned.toml").write_text('[monitor]\nbaseline_dir = "snapshots"\n' + MONITOR)
    assert cli_runner.invoke(cli, ["monitor", "--save-baselines"]).exit_code == 0
    (snapshot,) = Path("snapshots").glob("*.json")
    snapshot.write_text("{")
    assert cli_runner.invoke(cli, ["monitor"]).exit_code == 7


@pytest.mark.parametrize(
    ("args", "response", "rule"),
    [
        (["monitor"], {"ops": ["Demo"]}, "HIBP003"),
        (["domain-report", "example.test"], {"ops": ["Demo"]}, "HIBP003"),
        (["password", "--hashed", "A" * 40], "A" * 35 + ":7\n", "HIBP002"),
        (["password-range", "ABCDE"], "A" * 35 + ":7\n", "HIBP002"),
        (["pastes", EMAIL], [{"Source": "Demo", "Id": "123"}], "HIBP001"),
        (["stealer", "email", EMAIL], ["demo.test"], "HIBP001"),
        (
            ["account-range", EMAIL],
            [{"hashSuffix": hashlib.sha1(EMAIL.encode()).hexdigest()[6:], "websites": ["Demo"]}],
            "HIBP001",
        ),
        (
            ["account-range", "ABCDEF"],
            [{"hashSuffix": "A" * 34, "websites": ["Demo"]}],
            "HIBP001",
        ),
    ],
)
def test_positive_sarif(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, args: list[str], response: object, rule: str
) -> None:
    Path("pwned.toml").write_text(MONITOR)
    if isinstance(response, str):
        httpx_mock.add_response(text=response)
    else:
        httpx_mock.add_response(json=response)
    if args[0] == "domain-report":
        httpx_mock.add_response(json=[{"Name": "Demo"}])
    result = cli_runner.invoke(cli, [*args, "--format", "sarif", "--fail-if-pwned"])
    assert result.exit_code == 8, result.output
    findings = json.loads(result.stdout)["runs"][0]["results"]
    assert [entry["ruleId"] for entry in findings] == [rule]
    assert "A" * 34 not in result.stdout
    if args[0] == "domain-report":
        assert "stealer logs" not in findings[0]["message"]["text"]


def test_single_password_sarif_respects_threshold(cli_runner: CliRunner, tmp_path: Path) -> None:
    digest = "A" * 40
    dump = tmp_path / "dump.txt"
    dump.write_text(digest + ":1\n")
    result = cli_runner.invoke(
        cli,
        [
            "password",
            "--offline-db",
            str(dump),
            "--hashed",
            "--threshold",
            "2",
            "--fail-if-pwned",
            "--format",
            "sarif",
            digest,
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["runs"][0]["results"] == []


def test_legacy_password_batch_429_is_rate_limited(
    cli_runner: CliRunner, httpx_mock: HTTPXMock
) -> None:
    httpx_mock.add_response(status_code=429, headers={"Retry-After": "0"}, is_reusable=True)
    result = cli_runner.invoke(
        cli,
        ["password", "--stdin", "--hashed", "--json"],
        input="A" * 40 + "\n" + "B" * 40 + "\n",
    )
    assert [item["error"] for item in json.loads(result.stdout)] == ["HTTP 429", "HTTP 429"]
    assert result.exit_code == 5


@pytest.mark.parametrize("alias", ["findings", "breaches", "pastes", "new_exposures"])
def test_domain_aliases_are_data(cli_runner: CliRunner, httpx_mock: HTTPXMock, alias: str) -> None:
    httpx_mock.add_response(json={alias: ["Demo"]})
    httpx_mock.add_response(method="POST", is_optional=True)
    flags = ["--format", "sarif", "--notify-webhook", "https://hooks.example.test/events"]
    result = cli_runner.invoke(cli, DOMAIN + flags)
    assert result.exit_code == 0, result.exception
    assert json.loads(result.stdout)["runs"][0]["results"][0]["ruleId"] == "HIBP003"
    assert len(httpx_mock.get_requests(method="POST")) == 1


@pytest.mark.parametrize("command", ["audit", "domain-report"])
def test_catalog_failure_warns_without_losing_results(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, command: str
) -> None:
    if command == "audit":
        Path("data.csv").write_text("name,password,url\nDemo,fixture,https://example.test\n")
        Path("dump").write_text("A" * 40 + ":7\n")
        args = [
            "audit",
            "data.csv",
            "--source",
            "csv",
            "--allow-partial",
            "--offline-db",
            "dump",
            "--check-breaches",
        ]
    else:
        args = ["domain-report", "example.test"]
        httpx_mock.add_response(json={"ops": ["Demo"]})
    httpx_mock.add_response(status_code=503)
    result = cli_runner.invoke(cli, [*args, "--json"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["catalog_warning"]
    assert "warning" in result.stderr.lower()


@pytest.mark.parametrize("fail", [False, True])
def test_rejected_only_audit_notifies_and_honors_fail_flag(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, fail: bool
) -> None:
    Path("data.csv").write_text("name,username,password\nDemo,rejected@example.test,fixture\n")
    Path("dump").write_text("A" * 40 + ":7\n")
    httpx_mock.add_response(method="GET", status_code=400)
    httpx_mock.add_response(method="POST", is_optional=True)
    args = [
        "audit",
        "data.csv",
        "--source",
        "csv",
        "--allow-partial",
        "--offline-db",
        "dump",
        "--check-breaches",
    ]
    if fail:
        args.append("--fail-if-pwned")
    result = cli_runner.invoke(
        cli, [*args, "--json", "--notify-webhook", "https://hooks.example.test/events"]
    )
    assert result.exit_code == (8 if fail else 0), result.exception
    summary = json.loads(result.stdout)
    assert summary["breach_correlated_entries"] == 0
    assert summary["rejected_accounts"] == 1
    assert "HTTP 400" in result.stderr
    assert "rejected@example.test" not in result.output
    [post] = httpx_mock.get_requests(method="POST")
    assert b"HTTP 400" in post.content
    assert b"rejected@example.test" not in post.content


def test_rejected_audit_account_stays_out_of_notification(
    cli_runner: CliRunner, httpx_mock: HTTPXMock
) -> None:
    Path("data.csv").write_text(
        "name,username,password\n"
        "Rejected,rejected@example.test,fixture\n"
        "Exposed,help@example.test,fixture\n"
    )
    Path("dump").write_text(hashlib.sha1(b"fixture").hexdigest().upper() + ":7\n")

    def respond(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(200)
        if request.url.path.endswith("/subscription/status"):
            return httpx.Response(404)
        if "rejected" in request.url.path:
            return httpx.Response(400)
        return httpx.Response(200, json=[{"Name": "Demo"}])

    httpx_mock.add_callback(respond, is_reusable=True)
    args = ["audit", "data.csv", "--source", "csv", "--offline-db", "dump", "--check-breaches"]
    result = cli_runner.invoke(
        cli,
        [*args, "--check-reuse", "--json", "--notify-webhook", "https://hooks.example.test/events"],
    )
    assert result.exit_code == 0, result.exception
    assert json.loads(result.stdout)["compromised_entries"] == 2
    [post] = httpx_mock.get_requests(method="POST")
    payload = post.content.decode()
    assert "help@example.test" in payload
    assert "incomplete" in payload
    assert "rejected@example.test" not in payload
    assert "for 1 vault account(s)" in result.stderr
    assert "rejected@example.test" not in result.output


def test_invalid_csv_is_file_error(cli_runner: CliRunner) -> None:
    Path("data.csv").write_text("name,password\n" + "a" * (csv.field_size_limit() + 1) + ",x\n")
    result = cli_runner.invoke(cli, ["audit", "data.csv", "--source", "csv"])
    assert result.exit_code == 7


@pytest.mark.parametrize(
    "args", [["monitor", "--db"], ["domain-report", "example.test", "--history-db"]]
)
def test_invalid_history_is_file_error(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, args: list[str]
) -> None:
    Path("pwned.toml").write_text(MONITOR)
    Path("bad.db").write_text("not a database")
    if args[0] == "domain-report":
        httpx_mock.add_response(json={"ops": ["Demo"]})
        httpx_mock.add_response(json=[{"Name": "Demo"}])
    result = cli_runner.invoke(cli, [*args, "bad.db"])
    assert result.exit_code == 7, result.exception
    if args[0] == "monitor":
        assert httpx_mock.get_requests() == []


@pytest.mark.parametrize(("status", "code"), [(400, 2), (401, 3), (403, 4), (429, 5), (503, 6)])
@pytest.mark.parametrize("args", [BATCH, ["monitor"]])
def test_target_failure_preserves_error_and_exit_code(
    cli_runner: CliRunner,
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    status: int,
    code: int,
) -> None:
    Path("pwned.toml").write_text(MONITOR)
    monkeypatch.setattr("pwned.client.time.sleep", lambda _: None)
    httpx_mock.add_response(status_code=status, is_reusable=True)
    result = cli_runner.invoke(cli, [*args, "--json", "--fail-if-pwned"], input=EMAIL + "\n")
    report = json.loads(result.stdout)
    rows = report["domains"] if args == ["monitor"] else report
    assert rows[0]["status"] == "error"
    assert result.exit_code == code, result.output


def test_monitor_typed_failure_takes_priority_over_network_error_and_findings(
    cli_runner: CliRunner, httpx_mock: HTTPXMock
) -> None:
    Path("pwned.toml").write_text(
        f'[[accounts]]\nemail = "{EMAIL}"\n' + MONITOR + '[[domains]]\ndomain = "other.test"\n'
    )
    httpx_mock.add_response(status_code=403)
    httpx_mock.add_response(status_code=503)
    httpx_mock.add_response(json={"ops": ["Demo"]})
    result = cli_runner.invoke(cli, ["monitor", "--json", "--fail-if-pwned"])
    assert json.loads(result.stdout)["new_exposures"] == 1
    assert result.exit_code == 4


@pytest.mark.parametrize("precheck", [True, False])
def test_monitor_domain_log_failure_keeps_previous_snapshot(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, precheck: bool
) -> None:
    Path("pwned.toml").write_text(
        '[monitor]\nbaseline_dir = "snapshots"\n' + MONITOR + "include_stealer_logs = true\n"
    )
    args = ["monitor", "--save-baselines", "--json", "--fail-if-pwned"]
    if precheck:
        args.append("--smart-precheck")
        httpx_mock.add_response(json={"Name": "Demo"})
    httpx_mock.add_response(json={})
    httpx_mock.add_response(json={})
    assert cli_runner.invoke(cli, args).exit_code == 0
    for status, code in ((403, 4), (200, 8)):
        httpx_mock.add_response(json={"Name": "Demo"} if precheck else {})
        httpx_mock.add_response(status_code=status, json={"ops": ["demo.test"]})
        result = cli_runner.invoke(cli, args)
        assert result.exit_code == code, result.output
        assert json.loads(result.stdout)["domains_skipped"] == int(precheck)


def test_password_batch_errors_fail_without_findings_flag(
    cli_runner: CliRunner, httpx_mock: HTTPXMock
) -> None:
    httpx_mock.add_response(status_code=503, is_reusable=True)
    result = cli_runner.invoke(cli, ["password", "--stdin", "--json"], input="one\ntwo\n")
    assert [r["status"] for r in json.loads(result.stdout)] == ["error", "error"]
    assert result.exit_code == 6


def test_password_batch_upstream_failure_takes_priority_over_findings(
    cli_runner: CliRunner, httpx_mock: HTTPXMock
) -> None:
    httpx_mock.add_response(url="https://api.pwnedpasswords.com/range/AAAAA", text="A" * 35 + ":4")
    httpx_mock.add_response(
        url="https://api.pwnedpasswords.com/range/BBBBB", status_code=503, is_reusable=True
    )
    result = cli_runner.invoke(
        cli,
        ["password", "--stdin", "--hashed", "--json", "--fail-if-pwned"],
        input="A" * 40 + "\n" + "B" * 40 + "\n",
    )
    assert [r["status"] for r in json.loads(result.stdout)] == ["pwned", "error"]
    assert result.exit_code == 6


@pytest.mark.parametrize("offline", [False, True])
def test_password_batch_invalid_hash_fails(cli_runner: CliRunner, offline: bool) -> None:
    args = ["password", "--stdin", "--hashed", "--json"]
    if offline:
        Path("dump").write_text("A" * 40 + ":5\n")
        args += ["--offline-db", "dump"]
    result = cli_runner.invoke(cli, args, input="invalid\ninvalid\n")
    assert json.loads(result.stdout)[0]["status"] == "error"
    assert result.exit_code == 2


@pytest.mark.parametrize(("failure", "code"), [("outfile", 7), ("database", 7), ("webhook", 6)])
def test_monitor_retries_failed_output_without_advancing_state(
    cli_runner: CliRunner, api: HTTPXMock, failure: str, code: int
) -> None:
    Path("pwned.toml").write_text(
        f'[monitor]\nbaseline_dir = "snapshots"\n[[accounts]]\nemail = "{EMAIL}"\n' + MONITOR
    )
    Path("occupied").write_text("keep me")
    args = ["monitor", "--save-baselines", "--json", "--fail-if-pwned"]
    if failure == "webhook":
        args += ["--notify-webhook", "https://hooks.example.test/events"]
        api.add_response(method="POST", status_code=503)
        api.add_response(method="POST", status_code=200, is_optional=True)
    db = Path("history.db")
    flags = ["--db", str(db)]
    if failure == "outfile":
        flags += ["--outfile", "occupied"]
    elif failure == "database":
        flags = ["--db", "occupied"]
    first = cli_runner.invoke(cli, args + flags)
    assert first.exit_code == code, first.exception
    assert Path("occupied").read_text() == "keep me"
    with ExposureHistoryStore(db) as store:
        assert store.get_trend_summary().total_runs == 0
    for expected in (2, 0):
        retry = cli_runner.invoke(cli, [*args, "--db", str(db)])
        assert retry.exit_code == (8 if expected else 0), retry.output
        data = json.loads(retry.stdout)
        assert data["new_exposures"] == data["history_summary"]["new_in_latest_run"] == expected
    if failure == "webhook":
        assert len(api.get_requests(method="POST")) == 2


def _sha1_upper(value: str) -> str:
    return hashlib.sha1(value.encode()).hexdigest().upper()


@pytest.mark.parametrize("source", ["--file", "--stdin"])
def test_password_batch_ignores_leading_utf8_bom(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, tmp_path: Path, source: str
) -> None:
    pwned = _sha1_upper("password")
    later = _sha1_upper("\ufeffsecond")
    requested: list[str] = []

    def ranges(request: httpx.Request) -> httpx.Response:
        prefix = request.url.path.rsplit("/", 1)[-1]
        requested.append(prefix)
        return httpx.Response(
            200, text=f"{pwned[5:]}:9" if prefix == pwned[:5] else "0" * 35 + ":0"
        )

    httpx_mock.add_callback(ranges, is_reusable=True)
    body = "\ufeffpassword\n\ufeffsecond\n"
    args = ["password", "--json", "--fail-if-pwned"]
    if source == "--file":
        path = tmp_path / "passwords.txt"
        path.write_text(body, encoding="utf-8")
        result = cli_runner.invoke(cli, [*args, "--file", str(path)])
    else:
        result = cli_runner.invoke(cli, [*args, "--stdin"], input=body)

    assert sorted(requested) == sorted([pwned[:5], later[:5]])
    assert [r["status"] for r in json.loads(result.stdout)] == ["pwned", "clean"]
    assert result.exit_code == 8


@pytest.mark.parametrize("source", ["--file", "--stdin"])
def test_account_batch_ignores_leading_utf8_bom(
    cli_runner: CliRunner, api: HTTPXMock, tmp_path: Path, source: str
) -> None:
    body = f"\ufeff{EMAIL}\n"
    args = ["account", "--rpm", "1000", "--json", "--fail-if-pwned"]
    if source == "--file":
        path = tmp_path / "accounts.txt"
        path.write_text(body, encoding="utf-8")
        result = cli_runner.invoke(cli, [*args, "--file", str(path)])
    else:
        result = cli_runner.invoke(cli, [*args, "--stdin"], input=body)

    paths = [request.url.raw_path.decode() for request in api.get_requests()]
    assert len(paths) == 1
    assert paths[0].startswith("/api/v3/breachedaccount/ops%40example.test")
    assert [r["account"] for r in json.loads(result.stdout)] == [EMAIL]
    assert result.exit_code == 8


def test_custom_wordlist_removes_only_one_bom(tmp_path: Path) -> None:
    path = tmp_path / "words.txt"
    path.write_text("\ufeff\ufeffword\nother\n", encoding="utf-8")
    assert load_custom_wordlist(path) == ["\ufeffword", "other"]


@pytest.mark.parametrize("command", ["account", "password"])
def test_invalid_batch_encoding(command: str, cli_runner: CliRunner, tmp_path: Path) -> None:
    path = tmp_path / "batch.txt"
    path.write_bytes(b"sensitive-input\n\xff")
    result = cli_runner.invoke(cli, [command, "--file", str(path)])
    assert result.exit_code == 7
    assert "UTF-8" in result.stderr and path.name in result.stderr
    assert "sensitive-input" not in result.output


@pytest.mark.parametrize("suffix", ["a" * 33, "a" * 35, "ﬀ" + "a" * 32, "g" * 34])
def test_account_range_malformed_suffix_is_not_clean(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, suffix: str
) -> None:
    httpx_mock.add_response(json=[{"hashSuffix": suffix, "websites": ["Demo"]}])
    result = cli_runner.invoke(cli, ["account-range", EMAIL, "--fail-if-pwned"])
    assert result.exit_code == 1
    assert "schema" in result.stderr


@pytest.mark.parametrize("command", [DOMAIN, ["stealer", *DOMAIN]])
@pytest.mark.parametrize(("values", "code"), [([], 0), (["Demo"], 8)])
def test_domain_exit_requires_findings(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, command: list[str], values: list[str], code: int
) -> None:
    data = {"empty": [], "other": values}
    httpx_mock.add_response(json=data)
    result = cli_runner.invoke(cli, [*command, "--json", "--fail-if-pwned"])
    assert json.loads(result.stdout) == data
    assert result.exit_code == code


@pytest.mark.parametrize("args", [BATCH, ["password", "--stdin"], ["auth", "set", "--stdin"]])
def test_invalid_stdin_is_a_file_error(cli_runner: CliRunner, args: list[str]) -> None:
    result = cli_runner.invoke(cli, args, input=b"private\xff\n")
    assert result.exit_code == 7
    assert "stdin" in result.stderr
    assert "private" not in result.output


def test_stdin_rejects_surrogateescaped_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    from io import StringIO

    from pwned.cli import _stdin_lines
    from pwned.cli_helpers import FileOrStoreError

    monkeypatch.setattr("sys.stdin", StringIO("private\udcff\n"))
    with pytest.raises(FileOrStoreError, match="stdin"):
        list(_stdin_lines())


@pytest.mark.parametrize("value", [b"[" * 3000 + b"]" * 3000, b"9" * 5000, b"\xff"])
def test_monitor_toml_decoder_limits_are_config_errors(
    cli_runner: CliRunner, tmp_path: Path, value: bytes
) -> None:
    config = tmp_path / "limits.toml"
    config.write_bytes(b"accounts = " + value)
    result = cli_runner.invoke(cli, ["monitor", "--config", str(config)])
    assert result.exit_code == 7
    assert config.name in result.stderr


@pytest.mark.parametrize("command", ["compact", "build-bloom", "download"])
def test_offline_stats_cannot_overwrite_dump(
    cli_runner: CliRunner, tmp_path: Path, command: str
) -> None:
    source = tmp_path / "source"
    source.write_text("A" * 40 + ":2\n")
    output = tmp_path / "dump"
    args = ["--single"] if command == "download" else [str(source)]
    with patch("pwned.cli_commands.download_offline_db", return_value={"done": True}) as download:
        result = cli_runner.invoke(
            cli, ["offline", command, *args, "dump", "--outfile", str(output), "--force"]
        )
    assert result.exit_code == 2
    assert "--outfile" in result.stderr
    download.assert_not_called()
    assert not output.exists()


@pytest.mark.parametrize("name", ["abcde.txt", ".pwned-index.json"])
def test_offline_stats_cannot_replace_range_or_index(cli_runner: CliRunner, name: str) -> None:
    Path("ranges").mkdir()
    with patch("pwned.cli_commands.download_offline_db", return_value={"done": True}) as download:
        result = cli_runner.invoke(
            cli, ["offline", "download", "ranges", "--outfile", f"ranges/{name}", "--force"]
        )
    assert result.exit_code == 2
    download.assert_not_called()


@pytest.mark.parametrize("override", [False, True])
def test_monitor_report_cannot_replace_history(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, override: bool
) -> None:
    db = Path("history.db")
    with ExposureHistoryStore(db):
        pass
    Path("pwned.toml").write_text('[monitor]\ndb = "history.db"\n' + MONITOR)
    httpx_mock.add_response(json={"ops": ["Demo"]}, is_optional=True)
    args = ["--db", str(db.absolute())] if override else []
    result = cli_runner.invoke(cli, ["monitor", *args, "--outfile", str(db), "--force"])
    assert db.read_bytes().startswith(b"SQLite format 3")
    assert result.exit_code == 2
    assert "--outfile" in result.stderr


def test_domain_report_cannot_replace_history(cli_runner: CliRunner, httpx_mock: HTTPXMock) -> None:
    db = Path("history.db")
    with ExposureHistoryStore(db):
        pass
    httpx_mock.add_response(json={}, is_optional=True)
    httpx_mock.add_response(json=[], is_optional=True)
    result = cli_runner.invoke(
        cli,
        ["domain-report", "example.test", "--history-db", str(db), "--outfile", str(db), "--force"],
    )
    assert db.read_bytes().startswith(b"SQLite format 3")
    assert result.exit_code == 2


@pytest.mark.parametrize("args", [ACCOUNT, BATCH, DOMAIN, ["search", EMAIL]])
def test_report_cannot_replace_saved_baseline(
    cli_runner: CliRunner, httpx_mock: HTTPXMock, args: list[str]
) -> None:
    for payload in ([{"Name": "Demo"}], []):
        httpx_mock.add_response(json={} if args == DOMAIN else payload, is_optional=True)
    result = cli_runner.invoke(
        cli,
        [*args, "--save-baseline", "snapshot", "--outfile", "snapshot", "--force"],
        input=EMAIL,
    )
    assert result.exit_code == 2
    assert "--outfile" in result.stderr
    assert not Path("snapshot").exists()


def test_undecodable_wordlist_names_the_file_without_bytes(tmp_path: Path) -> None:
    path = tmp_path / "words.txt"
    path.write_bytes(b"s3cret-\xff\n")
    with pytest.raises(ValueError) as excinfo:
        load_custom_wordlist(path)
    assert str(excinfo.value) == f"Could not decode {path} as UTF-8."
