"""Dated records showing that an audit ran, what it covered and how it ended.

A record holds no passwords, hashes, email addresses, usernames, entry names, file paths or
error messages. It holds only counts, settings, and the scope label the user typed.
"""

from __future__ import annotations

import re
import tempfile
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, Field

from pwned import __version__
from pwned.audit import AuditEntry, AuditSummary, ExportSource
from pwned.baseline import save_baseline
from pwned.models import NonNegativeInt, _HIBPBase
from pwned.offline import OfflinePasswordsClient

EvidenceCheck = Literal[
    "passwords",
    "reuse",
    "strength",
    "ad_hygiene",
    "custom_wordlist",
    "site_breaches",
    "account_breaches",
    "stealer_logs",
]

# Record file names, in lowercase.
EVIDENCE_FILE_RE = re.compile(r"audit-\d{8}t\d{6}z-[0-9a-f]{8}\.json")


class EvidencePasswordData(_HIBPBase):
    """Where the breached-password data came from."""

    kind: Literal["online", "offline"]
    format: str | None = None
    modified_at: AwareDatetime | None = None
    cache_enabled: bool = False
    allow_partial: bool = False


class EvidenceCounts(_HIBPBase):
    """Audit totals. None means that the check did not run or did not finish."""

    entries: NonNegativeInt | None = None
    hashed_entries: NonNegativeInt | None = None
    unique_passwords: NonNegativeInt | None = None
    compromised_entries: NonNegativeInt | None = None
    reused_groups: NonNegativeInt | None = None
    weak_entries: NonNegativeInt | None = None
    ad_findings: NonNegativeInt | None = None
    wordlist_matches: NonNegativeInt | None = None
    breach_correlated_entries: NonNegativeInt | None = None
    rejected_accounts: NonNegativeInt | None = None
    failed_accounts: NonNegativeInt | None = None


class EvidenceRecord(_HIBPBase):
    """One audit run."""

    format_version: Literal[1] = 1
    pwned_version: str
    command: Literal["audit"] = "audit"
    started_at: AwareDatetime
    finished_at: AwareDatetime
    scope: str | None
    source: ExportSource
    outcome: Literal["completed", "incomplete", "failed"]
    error: str | None = None
    password_data: EvidencePasswordData | None = None
    hash_mode: Literal["sha1", "ntlm"]
    threshold: int = Field(ge=1)
    machine_accounts_excluded: bool
    checks: list[EvidenceCheck]
    counts: EvidenceCounts


class AuditEvidence:
    """Collects one audit's record and saves it as a new file in *directory*."""

    def __init__(
        self,
        directory: Path,
        *,
        scope: str | None,
        source: ExportSource,
        hash_mode: Literal["sha1", "ntlm"],
        threshold: int,
        machine_accounts_excluded: bool,
        checks: Sequence[EvidenceCheck],
    ) -> None:
        # Find out that records cannot be saved here before a long audit, not after it.
        directory.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=directory):
            pass
        self._directory = directory
        self._record = EvidenceRecord(
            pwned_version=__version__,
            started_at=(now := datetime.now(UTC)),
            finished_at=now,
            scope=scope,
            source=source,
            # Until finish() is called, the audit has not succeeded.
            outcome="failed",
            hash_mode=hash_mode,
            threshold=threshold,
            machine_accounts_excluded=machine_accounts_excluded,
            checks=list(checks),
            counts=EvidenceCounts(),
        )

    def _update(self, **changes: object) -> None:
        self._record = self._record.model_copy(update=changes)

    def loaded(self, entries: Sequence[AuditEntry]) -> None:
        """Record how many entries the export held."""
        hashed = sum(entry.is_hash for entry in entries)
        self._update(counts=EvidenceCounts(entries=len(entries), hashed_entries=hashed))

    def used_online(self, *, cache_enabled: bool) -> None:
        self._update(password_data=EvidencePasswordData(kind="online", cache_enabled=cache_enabled))

    def used_offline(self, client: OfflinePasswordsClient) -> None:
        modified = datetime.fromtimestamp(client.path.stat().st_mtime, UTC)
        self._update(
            password_data=EvidencePasswordData(
                kind="offline",
                format=client.format,
                modified_at=modified,
                allow_partial=client.allow_partial,
            )
        )

    def finish(self, summary: AuditSummary) -> None:
        """Record the results. A check that did not run stays None instead of zero."""
        checks = self._record.checks

        def ran(check: EvidenceCheck, count: int) -> int | None:
            return count if check in checks else None

        self._update(
            finished_at=datetime.now(UTC),
            # The warning covers an unavailable breach catalog and failed or rejected accounts.
            outcome="incomplete" if summary.catalog_warning else "completed",
            counts=self._record.counts.model_copy(
                update={
                    "unique_passwords": summary.unique_passwords,
                    "compromised_entries": summary.compromised_entries,
                    "reused_groups": ran("reuse", len(summary.reused_groups)),
                    "weak_entries": ran("strength", summary.weak_entries),
                    "ad_findings": ran("ad_hygiene", len(summary.ad_findings)),
                    "wordlist_matches": ran("custom_wordlist", summary.wordlist_matches),
                    "breach_correlated_entries": ran(
                        "site_breaches", summary.breach_correlated_entries
                    ),
                    "rejected_accounts": ran("account_breaches", summary.rejected_accounts),
                    "failed_accounts": ran("account_breaches", summary.failed_accounts),
                }
            ),
        )

    def stopped(self, error: str) -> None:
        """Record an error category, unless the audit itself had already finished."""
        if self._record.outcome == "failed":
            self._update(finished_at=datetime.now(UTC), error=error)

    def save(self) -> Path:
        stamp = self._record.started_at.strftime("%Y%m%dT%H%M%SZ")
        path = self._directory / f"audit-{stamp}-{uuid.uuid4().hex[:8]}.json"
        # Dumped here so that unset fields are written out as null, not left out.
        return save_baseline(path, self._record.model_dump(mode="json"))
