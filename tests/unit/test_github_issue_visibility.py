"""Exposure reports must not be posted to a public repository unless that is allowed."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from pwned.client import HIBPError
from pwned.monitor import load_monitor_config
from pwned.notify import GitHubIssueNotifyConfig, send_github_issue_notification

EXPOSED = {"breaches": [{"Name": "Adobe"}]}


def _send(repo_response: httpx.Response, calls: list[tuple[str, str]], **config: Any) -> None:
    """Send one alert and record the (method, path) of each request in *calls*."""

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        assert request.headers["Authorization"] == "Bearer fake"
        if request.url.path == "/repos/o/r":
            return repo_response
        if request.method == "GET":
            return httpx.Response(200, json=[])
        return httpx.Response(201, json={"number": 1})

    cfg = GitHubIssueNotifyConfig(repo="o/r", token="fake", **config)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        send_github_issue_notification(cfg, EXPOSED, client=client)


@pytest.mark.parametrize("dedup_title", [True, False])
def test_public_repository_is_refused_before_anything_is_posted(dedup_title: bool) -> None:
    calls: list[tuple[str, str]] = []
    with pytest.raises(HIBPError, match="o/r is public.*allow_public_repo"):
        _send(httpx.Response(200, json={"private": False}), calls, dedup_title=dedup_title)

    assert calls == [("GET", "/repos/o/r")]


@pytest.mark.parametrize("payload", [{}, [], None, {"private": None}, {"private": "true"}])
def test_unknown_visibility_is_refused(payload: Any) -> None:
    calls: list[tuple[str, str]] = []
    with pytest.raises(HIBPError, match="invalid repository response"):
        _send(httpx.Response(200, content=json.dumps(payload).encode()), calls)

    assert calls == [("GET", "/repos/o/r")]


def test_failed_visibility_check_posts_nothing() -> None:
    calls: list[tuple[str, str]] = []
    with pytest.raises(HIBPError, match="404"):
        _send(httpx.Response(404), calls)

    assert calls == [("GET", "/repos/o/r")]


def test_private_repository_is_posted_to() -> None:
    calls: list[tuple[str, str]] = []
    _send(httpx.Response(200, json={"private": True}), calls, dedup_title=False)

    assert calls == [("GET", "/repos/o/r"), ("POST", "/repos/o/r/issues")]


def test_allow_public_repo_skips_the_check() -> None:
    calls: list[tuple[str, str]] = []
    _send(httpx.Response(500), calls, dedup_title=False, allow_public_repo=True)

    assert calls == [("POST", "/repos/o/r/issues")]


def test_monitor_config_accepts_allow_public_repo(tmp_path: Path) -> None:
    config = tmp_path / "pwned.toml"
    config.write_text(
        '[notify.github_issue]\nrepo = "o/r"\ntoken = "fake"\nallow_public_repo = true\n'
        '[[accounts]]\nemail = "a@example.com"\n',
        encoding="utf-8",
    )

    github = load_monitor_config(config).notify.github_issue

    assert github is not None and github.allow_public_repo is True
