from __future__ import annotations

import sys

import pytest
from click.testing import CliRunner


@pytest.fixture(autouse=True)
def _no_os_keyring(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never touch the real OS keyring, even if the keyring extra is installed.

    Tests that need a keyring install their own fake in sys.modules.
    """
    monkeypatch.setitem(sys.modules, "keyring", None)


@pytest.fixture
def cli_runner() -> CliRunner:
    return CliRunner()
