"""Unsendable User-Agent and SMTP credentials fail with a clear message."""

from __future__ import annotations

import asyncio
import smtplib
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner

from pwned.async_client import AsyncHIBPClient
from pwned.cli import cli
from pwned.client import HIBPClient, HIBPError
from pwned.notify import EmailNotifyConfig, send_email_notification
from pwned.offline_download import download_offline_db
from pwned.passwords import AsyncPwnedPasswordsClient, PwnedPasswordsClient

CLIENTS: list[Callable[..., object]] = [
    HIBPClient,
    AsyncHIBPClient,
    PwnedPasswordsClient,
    AsyncPwnedPasswordsClient,
]


@pytest.mark.parametrize("make_client", CLIENTS)
@pytest.mark.parametrize("value", ["café", "a\nb", "a\x00b", "a\x7fb"])
def test_clients_reject_an_unsendable_user_agent(
    make_client: Callable[..., object], value: str
) -> None:
    with pytest.raises(ValueError, match="User-Agent must be printable ASCII") as caught:
        make_client(user_agent=value)

    assert not isinstance(caught.value, UnicodeError)


def test_injected_client_ignores_user_agent() -> None:
    with httpx.Client() as http:
        HIBPClient(user_agent="café", client=http)
        PwnedPasswordsClient(user_agent="café", client=http)


def test_user_agent_is_stripped_and_may_contain_spaces() -> None:
    with HIBPClient(user_agent=" my app/1.0 (contact) ") as client:
        assert client._client.headers["User-Agent"] == "my app/1.0 (contact)"


@pytest.mark.parametrize("directory", [False, True])
def test_download_rejects_user_agent_before_touching_the_disk(
    tmp_path: Path, directory: bool
) -> None:
    with pytest.raises(ValueError, match="User-Agent must be printable ASCII"):
        asyncio.run(
            download_offline_db(
                tmp_path / "dump", directory=directory, end_prefix=1, user_agent="café"
            )
        )

    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "args",
    [
        ["breaches"],
        ["doctor"],
        ["password-range", "5BAA6"],
        ["offline", "download", "dump"],
        ["serve", "--port", "0"],
    ],
    ids=lambda args: args[0],
)
def test_cli_reports_an_unsendable_user_agent(
    args: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(cli, args, env={"HIBP_USER_AGENT": "café"})

    assert result.exit_code == 2, result.output
    assert "User-Agent must be printable ASCII" in result.output


@pytest.mark.parametrize(
    ("username", "password"), [("user", "SECRETpwé"), ("SECRETuseré", "password")]
)
def test_email_rejects_non_ascii_credentials_before_connecting(
    monkeypatch: pytest.MonkeyPatch, username: str, password: str
) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        pytest.fail("connected to the SMTP server")

    monkeypatch.setattr(smtplib, "SMTP", refuse)
    config = EmailNotifyConfig(
        host="smtp.example.com",
        from_addr="a@example.com",
        to_addrs=["b@example.com"],
        username=username,
        password=password,
    )

    with pytest.raises(HIBPError, match="must be ASCII") as caught:
        send_email_notification(config, [{"Name": "Adobe"}])

    assert "SECRET" not in str(caught.value)
    assert caught.value.__cause__ is None
