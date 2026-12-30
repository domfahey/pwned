from __future__ import annotations

import contextlib
import json
import os
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from pwned._parsers import describe_json_error
from pwned.batch import AccountBatchItem
from pwned.formatting import serialize
from pwned.models import Breach, Paste, SearchResult


class BaselineError(ValueError):
    """A saved baseline is unreadable or has the wrong shape.

    ``path`` is the file the error is about, set only when the message already names that file.
    """

    def __init__(self, message: str, *, path: Path | None = None) -> None:
        super().__init__(message)
        self.path = path


@contextlib.contextmanager
def baseline_file_errors(path: Path) -> Iterator[None]:
    """Name ``path`` in any BaselineError raised while diffing data loaded from it.

    An error that carries a ``path`` already names its file and passes through unchanged. The
    message text is never searched: file names and aliases can match any part of it.
    """
    try:
        yield
    except BaselineError as exc:
        if exc.path is not None:
            raise
        raise BaselineError(f"Invalid baseline {path}: {exc}", path=path) from exc


def save_baseline(path: Path, data: Any) -> Path:
    """Serialize data as JSON and write it atomically to path."""
    payload = json.dumps(serialize(data), indent=2)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".json")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    return path


def load_baseline(path: Path) -> Any:
    """Load and parse a JSON baseline snapshot from path."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as exc:
        raise BaselineError(
            f"Invalid baseline JSON in {path}: {describe_json_error(exc)}.", path=path
        ) from exc


def apply_baseline[T](
    current: T,
    previous: Path | None,
    destination: Path | None,
    diff: Callable[[T, Any], T],
) -> T:
    """Compare before replacing the snapshot, even when both paths are identical."""
    result = current
    if previous is not None:
        loaded = load_baseline(previous)
        with baseline_file_errors(previous):
            result = diff(current, loaded)
    if destination is not None:
        save_baseline(destination, current)
    return result


def _breach_names(previous: Any) -> set[str]:
    if not isinstance(previous, list):
        raise BaselineError("Baseline breaches must be a JSON array.")
    return {
        item["Name"]
        for item in previous
        if isinstance(item, dict) and isinstance(item.get("Name"), str)
    }


def diff_breaches(current: Sequence[Breach], previous: Any) -> list[Breach]:
    """Return breaches in current whose Name was not present in previous."""
    seen = _breach_names(previous)
    return [breach for breach in current if breach.name not in seen]


def _diff_pastes(current: Sequence[Paste], previous: Any) -> list[Paste]:
    if not isinstance(previous, list):
        raise BaselineError("Baseline pastes must be a JSON array.")
    seen = {
        (item["Source"], item["Id"])
        for item in previous
        if (
            isinstance(item, dict)
            and isinstance(item.get("Source"), str)
            and isinstance(item.get("Id"), str)
        )
    }
    return [paste for paste in current if (paste.source, paste.id) not in seen]


def diff_search_result(current: SearchResult, previous: Any) -> SearchResult:
    """Return a SearchResult with only breaches, pastes, and stealer logs absent from previous."""
    if not isinstance(previous, dict):
        raise BaselineError("Baseline search result must be a JSON object.")

    # A missing field means "nothing seen". Only stealer_logs may also be null.
    new_breaches = diff_breaches(current.breaches, previous.get("breaches", []))
    new_pastes = _diff_pastes(current.pastes, previous.get("pastes", []))

    new_stealer_logs: list[str] | None
    if current.stealer_logs is None:
        new_stealer_logs = None
    else:
        raw_logs = previous.get("stealer_logs")
        if raw_logs is None:
            raw_logs = []
        if not isinstance(raw_logs, list):
            raise BaselineError("Baseline stealer_logs must be a JSON array.")
        seen_logs = {entry for entry in raw_logs if isinstance(entry, str)}
        new_stealer_logs = [log for log in current.stealer_logs if log not in seen_logs]

    return SearchResult(
        breaches=new_breaches,
        pastes=new_pastes,
        stealer_logs=new_stealer_logs,
    )


def diff_account_batch(
    current: Sequence[AccountBatchItem], previous: Any
) -> list[AccountBatchItem]:
    """Filter each account's breaches against previous, preserving error items."""
    if not isinstance(previous, list):
        raise BaselineError("Baseline account batch must be a JSON array.")

    prev_map: dict[str, set[str]] = {}
    for entry in previous:
        if isinstance(entry, dict) and isinstance(entry.get("account"), str):
            raw_breaches = entry.get("breaches") or []
            if isinstance(raw_breaches, list):
                prev_map.setdefault(entry["account"], set()).update(
                    b for b in raw_breaches if isinstance(b, str)
                )

    results: list[AccountBatchItem] = []
    for item in current:
        if item.status == "error":
            results.append(item)
            continue
        seen = prev_map.get(item.account, set())
        new_breaches = [b for b in item.breaches if b not in seen]
        results.append(
            AccountBatchItem(
                account=item.account,
                breaches=new_breaches,
                status="pwned" if new_breaches else "clean",
            )
        )
    return results


def diff_domain_breaches(current: Mapping[str, list[str]], previous: Any) -> dict[str, list[str]]:
    """Return {alias: new_breaches} for aliases with breaches absent from previous."""
    if not isinstance(previous, dict):
        raise BaselineError("Baseline domain breaches must be a JSON object.")

    result: dict[str, list[str]] = {}
    for alias, breaches in current.items():
        raw_prev = previous.get(alias, [])
        if not isinstance(raw_prev, list):
            # Aliases are keys read from a file, so the message does not name the one at fault.
            raise BaselineError("Baseline breaches for each alias must be a JSON array.")
        seen = {b for b in raw_prev if isinstance(b, str)}
        new_breaches = [b for b in breaches if b not in seen]
        if new_breaches:
            result[alias] = new_breaches
    return result
