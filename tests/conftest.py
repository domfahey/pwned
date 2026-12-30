from __future__ import annotations

import inspect
import sys
from typing import Any

import pytest
from click.testing import CliRunner, Result


@pytest.fixture(autouse=True)
def _no_webhook_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never post to a webhook exported in the developer's shell."""
    monkeypatch.delenv("PWNED_NOTIFY_WEBHOOK", raising=False)


@pytest.fixture(autouse=True)
def _no_os_keyring(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never touch the real OS keyring, even if the keyring extra is installed.

    Tests that need a keyring install their own fake in sys.modules.
    """
    monkeypatch.setitem(sys.modules, "keyring", None)


class _Click81Result(Result):
    @property
    def output(self) -> str:
        return self.stdout + self.stderr


class _Click81Runner(CliRunner):
    """Make click 8.1 results look like 8.2+: separate stderr, with both streams in output."""

    def __init__(self) -> None:
        options: dict[str, Any] = {"mix_stderr": False}
        super().__init__(**options)

    def invoke(self, *args: Any, **kwargs: Any) -> Result:
        result = super().invoke(*args, **kwargs)
        result.__class__ = _Click81Result
        return result


@pytest.fixture
def cli_runner() -> CliRunner:
    if "mix_stderr" in inspect.signature(CliRunner).parameters:
        return _Click81Runner()
    return CliRunner()
