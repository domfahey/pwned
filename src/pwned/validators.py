from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Any

from pydantic import GetCoreSchemaHandler, GetJsonSchemaHandler, SecretStr
from pydantic_core import CoreSchema, core_schema

from pwned.client import HIBPError
from pwned.config import DEFAULT_USER_AGENT
from pwned.models import PasswordChecker
from pwned.passwords import AsyncPwnedPasswordsClient, PwnedPasswordsClient


def _validate_threshold(threshold: int) -> None:
    if threshold < 1:
        raise ValueError("threshold must be at least 1")


def _check_breach_count(password: str, count: int, threshold: int) -> str:
    if count >= threshold:
        raise ValueError(f"Password has appeared {count:,} times in data breaches.")
    return password


def validate_password_not_pwned(
    password: str,
    *,
    threshold: int = 1,
    ntlm: bool = False,
    pad: bool = True,
    fail_open: bool = False,
    client: PasswordChecker | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> str:
    """Validate that a password has appeared fewer than `threshold` times in HIBP breaches."""
    _validate_threshold(threshold)
    try:
        if client is not None:
            count = client.check_password(password, ntlm=ntlm, pad=pad)
        else:
            with PwnedPasswordsClient(user_agent=user_agent) as owned_client:
                count = owned_client.check_password(password, ntlm=ntlm, pad=pad)
    except HIBPError:
        if fail_open:
            return password
        raise
    return _check_breach_count(password, count, threshold)


async def async_validate_password_not_pwned(
    password: str,
    *,
    threshold: int = 1,
    ntlm: bool = False,
    pad: bool = True,
    fail_open: bool = False,
    client: AsyncPwnedPasswordsClient | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> str:
    """Asynchronously validate that a password has appeared fewer than `threshold` times."""
    _validate_threshold(threshold)
    try:
        if client is not None:
            count = await client.check_password(password, ntlm=ntlm, pad=pad)
        else:
            async with AsyncPwnedPasswordsClient(user_agent=user_agent) as owned_client:
                count = await owned_client.check_password(password, ntlm=ntlm, pad=pad)
    except HIBPError:
        if fail_open:
            return password
        raise
    return _check_breach_count(password, count, threshold)


def make_password_validator(
    *,
    threshold: int = 1,
    ntlm: bool = False,
    pad: bool = True,
    fail_open: bool = False,
    client: PasswordChecker | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> Callable[[str], str]:
    """Return a single-argument password validator callable for frameworks like Pydantic."""
    _validate_threshold(threshold)

    def _validator(password: str) -> str:
        return validate_password_not_pwned(
            password,
            threshold=threshold,
            ntlm=ntlm,
            pad=pad,
            fail_open=fail_open,
            client=client,
            user_agent=user_agent,
        )

    return _validator


class _HiddenRejectedPassword:
    """Stand-in recorded as ValidationError input so the submitted password is not echoed."""

    __slots__ = ("message",)

    def __init__(self, message: str) -> None:
        self.message = message

    def __repr__(self) -> str:
        return "**********"

    def __str__(self) -> str:
        return "**********"


def _plain_password(value: str | SecretStr) -> str:
    if isinstance(value, SecretStr):
        return value.get_secret_value()
    return value


class _SafePasswordCheck:
    """Pydantic metadata that checks a ``SecretStr`` field without echoing the input."""

    __slots__ = ("client", "fail_open", "ntlm", "pad", "threshold", "user_agent")

    def __init__(
        self,
        *,
        threshold: int = 1,
        ntlm: bool = False,
        pad: bool = True,
        fail_open: bool = False,
        client: PasswordChecker | None = None,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        _validate_threshold(threshold)
        self.threshold = threshold
        self.ntlm = ntlm
        self.pad = pad
        self.fail_open = fail_open
        self.client = client
        self.user_agent = user_agent

    def __get_pydantic_core_schema__(
        self,
        _source: type[Any],
        _handler: GetCoreSchemaHandler,
    ) -> CoreSchema:
        # Pydantic records the raw input in validation errors, so a rejection returns a
        # redacted stand-in and a later step raises the error with that as its input.
        # Not a SecretStr subclass: pydantic 2.3 ignores custom schemas on those.
        def check(password: str) -> str | _HiddenRejectedPassword:
            try:
                validate_password_not_pwned(
                    password,
                    threshold=self.threshold,
                    ntlm=self.ntlm,
                    pad=self.pad,
                    fail_open=self.fail_open,
                    client=self.client,
                    user_agent=self.user_agent,
                )
            except ValueError as exc:
                return _HiddenRejectedPassword(str(exc))
            return password

        def finish(value: str | _HiddenRejectedPassword) -> SecretStr:
            if isinstance(value, _HiddenRejectedPassword):
                raise ValueError(value.message)
            return SecretStr(value)

        steps = [
            core_schema.no_info_plain_validator_function(check),
            core_schema.no_info_plain_validator_function(finish),
        ]
        python_schema = core_schema.chain_schema(
            [
                core_schema.union_schema(
                    [core_schema.is_instance_schema(SecretStr), core_schema.str_schema()]
                ),
                core_schema.no_info_plain_validator_function(_plain_password),
                *steps,
            ]
        )
        return core_schema.json_or_python_schema(
            python_schema=python_schema,
            json_schema=core_schema.chain_schema([core_schema.str_schema(), *steps]),
            serialization=core_schema.to_string_ser_schema(when_used="json"),
        )

    def __get_pydantic_json_schema__(
        self,
        _core_schema: CoreSchema,
        _handler: GetJsonSchemaHandler,
    ) -> dict[str, Any]:
        return {"type": "string", "format": "password", "writeOnly": True}


SafePassword = Annotated[SecretStr, _SafePasswordCheck()]
"""Pydantic/FastAPI password field that rejects breached passwords without echoing the input.

Validation errors record a redacted stand-in instead of the submitted password, including
in ``errors()`` output. The validated value is a ``SecretStr``.
"""


def make_safe_password(
    *,
    threshold: int = 1,
    ntlm: bool = False,
    pad: bool = True,
    fail_open: bool = False,
    client: PasswordChecker | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> Any:
    """Return a ``SafePassword`` type with the given breach-check options.

    Use the result as a field annotation; the validated value is a ``SecretStr``.
    """
    return Annotated[
        SecretStr,
        _SafePasswordCheck(
            threshold=threshold,
            ntlm=ntlm,
            pad=pad,
            fail_open=fail_open,
            client=client,
            user_agent=user_agent,
        ),
    ]
