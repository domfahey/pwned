"""Run the script embedded in action.yml with its commands recorded instead of executed."""

from __future__ import annotations

import re
import subprocess
import textwrap
from pathlib import Path
from typing import Any

import pytest

ACTION = Path(__file__).parents[2] / "action.yml"


def _run_action(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, returncode: int = 0, **inputs: str
) -> tuple[int, list[tuple[list[str], dict[str, Any]]]]:
    match = re.search(r"python -c '\n(.*?)\n +'", ACTION.read_text(encoding="utf-8"), re.S)
    assert match
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, returncode if cmd[0] == "uv" else 0)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setenv("GITHUB_ACTION_PATH", str(tmp_path / "action"))
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    for name in ("ARGS", "API_KEY", "VERSION", "OUTPUT_FILE"):
        monkeypatch.setenv(f"INPUT_{name}", inputs.get(name, ""))
    monkeypatch.setenv("INPUT_PYTHON_VERSION", "3.12")
    with pytest.raises(SystemExit) as exc_info:
        exec(textwrap.dedent(match[1]), {})  # noqa: S102
    assert isinstance(exc_info.value.code, int)
    return exc_info.value.code, calls


def test_installs_the_downloaded_action_from_its_lockfile(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    code, calls = _run_action(
        monkeypatch, tmp_path, returncode=8, ARGS="audit 'my vault.csv' --fail-if-pwned"
    )
    assert code == 8
    [(cmd, kwargs)] = calls
    assert cmd[:2] == ["uv", "run"]
    assert "--frozen" in cmd
    assert cmd[cmd.index("--project") + 1] == str(tmp_path / "action")
    assert cmd[-4:] == ["pwned", "audit", "my vault.csv", "--fail-if-pwned"]
    # Keep the environment out of the workspace and the action's own checkout.
    assert Path(kwargs["env"]["UV_PROJECT_ENVIRONMENT"]).is_relative_to(tmp_path)
    assert "main" not in " ".join(cmd)


def test_version_input_uses_that_versions_lockfile(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _, calls = _run_action(monkeypatch, tmp_path, ARGS="--version", VERSION="v0.8.0")
    clone, checkout, run = calls
    source = clone[0][-1]
    assert clone[0][:2] == ["git", "clone"]
    assert checkout[0] == ["git", "-C", source, "checkout", "--quiet", "v0.8.0"]
    assert clone[1]["check"] and checkout[1]["check"]
    assert Path(source).is_relative_to(tmp_path)
    assert run[0][run[0].index("--project") + 1] == source
    assert "--frozen" in run[0]


def test_api_key_and_output_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    output = tmp_path / "report.sarif"
    _, calls = _run_action(
        monkeypatch, tmp_path, ARGS="breaches", API_KEY="fake-key", OUTPUT_FILE=str(output)
    )
    [(cmd, kwargs)] = calls
    assert kwargs["env"]["HIBP_API_KEY"] == "fake-key"
    assert "fake-key" not in cmd
    assert kwargs["stdout"].name == str(output)
    assert output.exists()
