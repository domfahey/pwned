from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result
from pytest_httpx import HTTPXMock

from pwned.audit import AuditEntry
from pwned.cli import cli
from pwned.cli_commands import _AUDIT_SOURCES

BASE = "https://haveibeenpwned.com/api/v3"
PASSWORDS_BASE = "https://api.pwnedpasswords.com"
API_KEY = "00000000000000000000000000000000"
SECRETS = ("SecretName", "secretuser", "secret.example", "S3cretPassw0rd", "secretdir")


@pytest.fixture
def evidence(tmp_path: Path) -> Path:
    return tmp_path / "evidence" / "2026"


@pytest.fixture
def vault(tmp_path: Path) -> Path:
    path = tmp_path / "secretdir" / "vault.csv"
    path.parent.mkdir()
    path.write_text(
        "name,url,username,password\n"
        "SecretName,https://secret.example,secretuser@secret.example,S3cretPassw0rd\n"
        "SecretName2,https://secret.example,other,S3cretPassw0rd\n",
        encoding="utf-8",
    )
    return path


@pytest.fixture
def dump(tmp_path: Path) -> Path:
    digest = hashlib.sha1(b"S3cretPassw0rd").hexdigest().upper()
    path = tmp_path / "secretdir-dump.txt"
    path.write_text(f"{digest}:7\n", encoding="utf-8")
    os.utime(path, (1_700_000_000, 1_700_000_000))
    return path


def _audit(*args: str | Path, options: tuple[str, ...] = (), source: str = "csv") -> Result:
    command = [*options, "audit", "--source", source, *map(str, args)]
    return CliRunner().invoke(cli, command)


def _record(directory: Path) -> dict[str, Any]:
    (path,) = directory.iterdir()
    text = path.read_text(encoding="utf-8")
    for secret in SECRETS:
        assert secret.lower() not in text.lower()
        assert secret.lower() not in path.name.lower()
    record = json.loads(text)
    assert isinstance(record, dict)
    return record


def test_completed_offline_audit(vault: Path, dump: Path, evidence: Path) -> None:
    before = datetime.now(UTC)
    result = _audit(
        vault,
        *(
            "--allow-partial",
            "--offline-db",
            dump,
            "--threshold",
            "2",
            "--check-reuse",
            "--check-strength",
        ),
        *("--evidence", evidence, "--evidence-scope", " Production AD "),
    )

    assert result.exit_code == 0, result.output
    record = _record(evidence)
    started = datetime.fromisoformat(record.pop("started_at"))
    finished = datetime.fromisoformat(record.pop("finished_at"))
    assert before <= started <= finished <= datetime.now(UTC)
    assert record.pop("pwned_version")
    weak = record["counts"].pop("weak_entries")
    assert isinstance(weak, int)
    assert record == {
        "format_version": 1,
        "command": "audit",
        "scope": "Production AD",
        "source": "csv",
        "outcome": "completed",
        "error": None,
        "password_data": {
            "kind": "offline",
            "format": "text",
            "modified_at": "2023-11-14T22:13:20Z",
            "cache_enabled": False,
            "allow_partial": True,
        },
        "hash_mode": "sha1",
        "threshold": 2,
        "machine_accounts_excluded": False,
        "checks": ["passwords", "reuse", "strength"],
        "counts": {
            "entries": 2,
            "hashed_entries": 0,
            "unique_passwords": 1,
            "compromised_entries": 2,
            "reused_groups": 1,
            "ad_findings": None,
            "wordlist_matches": None,
            "breach_correlated_entries": None,
            "rejected_accounts": None,
            "failed_accounts": None,
        },
    }


@pytest.mark.parametrize("source", _AUDIT_SOURCES)
@pytest.mark.parametrize("fails", [False, True])
def test_no_source_puts_vault_data_in_the_record(
    source: str,
    fails: bool,
    vault: Path,
    dump: Path,
    evidence: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def load(path: Path | None, **_: object) -> list[AuditEntry]:
        if fails:
            raise ValueError(f"Bad entry SecretName (secretuser) S3cretPassw0rd in {path}")
        return [AuditEntry(name="SecretName", username="secretuser", password="S3cretPassw0rd")]

    monkeypatch.setattr("pwned.cli_commands.load_export", load)
    monkeypatch.setattr("click.prompt", lambda *_, **__: "S3cretPassw0rd")
    ntlm_dump = tmp_path / "secretdir-ntlm.txt"
    ntlm_dump.write_text(f"{'0' * 32}:1\n", encoding="utf-8")
    wordlist = tmp_path / "secretdir-words.txt"
    wordlist.write_text("S3cretPassw0rd\n", encoding="utf-8")

    result = _audit(
        vault,
        *("--allow-partial", "--offline-db", ntlm_dump if source == "pwdump" else dump),
        *("--check-reuse", "--check-strength", "--check-ad-hygiene"),
        *("--custom-wordlist", wordlist, "--evidence", evidence),
        source=source,
    )

    record = _record(evidence)
    assert record["source"] == source
    assert record["scope"] is None
    if fails:
        assert result.exit_code == 7
        assert (record["outcome"], record["error"]) == ("failed", "file_or_store_error")
        assert set(record["counts"].values()) == {None}
        assert record["password_data"] is None
    else:
        assert result.exit_code == 0, result.output
        assert record["outcome"] == "completed"
        assert record["counts"]["wordlist_matches"] == 1


def test_hashes_that_cannot_be_strength_checked_are_counted(tmp_path: Path, evidence: Path) -> None:
    export = tmp_path / "hashes.pwdump"
    export.write_text(f"CORP\\alice:1001:{'a' * 32}:{'b' * 32}:::\n", encoding="utf-8")
    dump = tmp_path / "ntlm.txt"
    dump.write_text(f"{'0' * 32}:1\n", encoding="utf-8")

    result = _audit(
        export,
        *(
            "--allow-partial",
            "--offline-db",
            dump,
            "--check-strength",
            "--exclude-machines",
            "--evidence",
            evidence,
        ),
        source="pwdump",
    )

    assert result.exit_code == 0, result.output
    record = _record(evidence)
    assert (record["hash_mode"], record["machine_accounts_excluded"]) == ("ntlm", True)
    assert (record["counts"]["entries"], record["counts"]["hashed_entries"]) == (1, 1)


def test_failed_password_lookup_leaves_results_unknown(
    vault: Path, evidence: Path, httpx_mock: HTTPXMock
) -> None:
    httpx_mock.add_response(status_code=503, is_reusable=True)

    result = _audit(vault, "--evidence", evidence, options=("--cache",))

    assert result.exit_code == 6
    record = _record(evidence)
    assert (record["outcome"], record["error"]) == ("failed", "network_error")
    assert record["password_data"] == {
        "kind": "online",
        "format": None,
        "modified_at": None,
        "cache_enabled": True,
        "allow_partial": False,
    }
    assert record["counts"]["entries"] == 2
    assert record["counts"]["compromised_entries"] is None


def _breach_catalog(httpx_mock: HTTPXMock, status_code: int = 200) -> None:
    httpx_mock.add_response(url=f"{BASE}/breaches", json=[], status_code=status_code)


def test_breach_check_without_api_key_does_not_claim_account_lookups(
    vault: Path, dump: Path, evidence: Path, httpx_mock: HTTPXMock
) -> None:
    _breach_catalog(httpx_mock)

    result = _audit(vault, "--offline-db", dump, "--check-breaches", "--evidence", evidence)

    assert result.exit_code == 0, result.output
    record = _record(evidence)
    assert record["checks"] == ["passwords", "site_breaches"]
    assert record["outcome"] == "completed"
    assert record["counts"]["breach_correlated_entries"] == 0
    assert record["counts"]["failed_accounts"] is None


def test_unavailable_breach_catalog_is_incomplete(
    vault: Path, dump: Path, evidence: Path, httpx_mock: HTTPXMock
) -> None:
    _breach_catalog(httpx_mock, status_code=404)

    result = _audit(vault, "--offline-db", dump, "--check-breaches", "--evidence", evidence)

    assert result.exit_code == 0, result.output
    assert _record(evidence)["outcome"] == "incomplete"


@pytest.mark.parametrize(
    ("status", "outcome", "failed", "rejected"),
    [(404, "completed", 0, 0), (500, "incomplete", 1, 0), (400, "incomplete", 0, 1)],
)
def test_account_lookup_outcomes(
    status: int,
    outcome: str,
    failed: int,
    rejected: int,
    vault: Path,
    dump: Path,
    evidence: Path,
    httpx_mock: HTTPXMock,
) -> None:
    _breach_catalog(httpx_mock)
    httpx_mock.add_response(url=f"{BASE}/subscription/status", status_code=404, is_optional=True)
    httpx_mock.add_response(status_code=status, is_reusable=True)

    _audit(
        vault,
        *("--offline-db", dump, "--check-breaches", "--include-stealer-logs"),
        *("--evidence", evidence),
        options=("--api-key", API_KEY),
    )

    record = _record(evidence)
    assert record["checks"] == ["passwords", "site_breaches", "account_breaches", "stealer_logs"]
    assert record["outcome"] == outcome
    assert record["counts"]["failed_accounts"] == failed
    assert record["counts"]["rejected_accounts"] == rejected


def test_cancelled_audit_is_recorded(
    vault: Path, evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupt(*_: object, **__: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("pwned.cli_commands.load_export", interrupt)

    assert _audit(vault, "--evidence", evidence).exit_code == 130
    record = _record(evidence)
    assert (record["outcome"], record["error"]) == ("failed", "cancelled")


def test_unexpected_error_is_recorded(
    vault: Path, dump: Path, evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def crash(*_: object, **__: object) -> None:
        raise TypeError("S3cretPassw0rd")

    monkeypatch.setattr("pwned.cli_commands.audit_entries", crash)

    assert _audit(vault, "--offline-db", dump, "--evidence", evidence).exit_code == 1
    record = _record(evidence)
    assert (record["outcome"], record["error"]) == ("failed", "error")


def test_unreadable_password_data_is_recorded(
    vault: Path, dump: Path, evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreadable(*_: object, **__: object) -> None:
        raise OSError(f"Input/output error: {dump}")

    monkeypatch.setattr("pwned.cli_commands.audit_entries", unreadable)

    assert _audit(vault, "--offline-db", dump, "--evidence", evidence).exit_code == 7
    record = _record(evidence)
    assert (record["outcome"], record["error"]) == ("failed", "file_or_store_error")


def test_audit_that_finished_stays_completed_when_the_report_fails(
    vault: Path, dump: Path, evidence: Path, tmp_path: Path
) -> None:
    report = tmp_path / "report.txt"
    report.write_text("keep", encoding="utf-8")

    result = _audit(
        vault, "--offline-db", dump, "--evidence", evidence, options=("--outfile", str(report))
    )

    assert result.exit_code == 7
    record = _record(evidence)
    assert (record["outcome"], record["error"]) == ("completed", None)


def test_each_run_adds_a_record(vault: Path, dump: Path, evidence: Path) -> None:
    for _ in range(2):
        _audit(vault, "--offline-db", dump, "--evidence", evidence)
    assert len(list(evidence.glob("audit-*.json"))) == 2


def test_unusable_directory_stops_before_any_lookup(vault: Path, tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("", encoding="utf-8")

    result = _audit(vault, "--evidence", blocker / "evidence")

    assert result.exit_code == 7
    assert "Error:" in result.output


def _break_saving(monkeypatch: pytest.MonkeyPatch) -> None:
    def full(*_: object) -> None:
        raise OSError("No space left on device")

    monkeypatch.setattr("pwned.evidence.save_baseline", full)


def test_report_is_still_printed_when_the_record_cannot_be_saved(
    vault: Path, dump: Path, evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _break_saving(monkeypatch)

    result = _audit(vault, "--offline-db", dump, "--fail-if-pwned", "--evidence", evidence)

    assert result.exit_code == 7
    assert "SecretName" in result.output
    assert "No space left on device" in result.output


def test_audit_error_is_kept_when_the_record_cannot_be_saved(
    vault: Path, evidence: Path, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    httpx_mock.add_response(status_code=503, is_reusable=True)
    _break_saving(monkeypatch)

    result = _audit(vault, "--evidence", evidence)

    assert result.exit_code == 6
    assert "Warning: could not save the evidence record: No space left" in result.output


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("--evidence-scope", "AD"), "--evidence-scope requires --evidence."),
        (("--evidence", "e", "--evidence-scope", " "), "--evidence-scope cannot be blank."),
    ],
)
def test_scope_validation(vault: Path, args: tuple[str, ...], message: str) -> None:
    result = _audit(vault, *args)
    assert result.exit_code == 2
    assert message in result.output


def test_outfile_cannot_replace_a_record(vault: Path, dump: Path, evidence: Path) -> None:
    _audit(vault, "--offline-db", dump, "--evidence", evidence)
    (record,) = evidence.iterdir()
    original = record.read_bytes()

    result = _audit(
        vault,
        *("--offline-db", dump, "--evidence", evidence),
        options=("--outfile", str(record), "--force"),
    )

    assert result.exit_code == 2
    assert "--outfile cannot replace" in result.output
    assert record.read_bytes() == original
