from __future__ import annotations

from collections.abc import Callable
from typing import Any, ClassVar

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


class SafePassword(SecretStr):
    """Pydantic/FastAPI password field that rejects breached passwords without echoing the input.

    Validation errors record a redacted stand-in instead of the submitted password, including
    when ``errors(include_input=True)`` is used. The validated value is a ``SecretStr``.
    """

    _threshold: ClassVar[int] = 1
    _ntlm: ClassVar[bool] = False
    _pad: ClassVar[bool] = True
    _fail_open: ClassVar[bool] = False
    _client: ClassVar[PasswordChecker | None] = None
    _user_agent: ClassVar[str] = DEFAULT_USER_AGENT

    @classmethod
    def __get_pydantic_core_schema__(
        cls,
        _source: type[Any],
        _handler: GetCoreSchemaHandler,
    ) -> CoreSchema:
        def check(password: str) -> str | _HiddenRejectedPassword:
            try:
                validate_password_not_pwned(
                    password,
                    threshold=cls._threshold,
                    ntlm=cls._ntlm,
                    pad=cls._pad,
                    fail_open=cls._fail_open,
                    client=cls._client,
                    user_agent=cls._user_agent,
                )
            except ValueError as exc:
                return _HiddenRejectedPassword(str(exc))
            return password

        def finish(value: str | _HiddenRejectedPassword) -> SafePassword:
            if isinstance(value, _HiddenRejectedPassword):
                raise ValueError(value.message)
            return cls(value)

        python_schema = core_schema.chain_schema(
            [
                core_schema.union_schema(
                    [
                        core_schema.is_instance_schema(SecretStr),
                        core_schema.str_schema(),
                    ]
                ),
                core_schema.no_info_plain_validator_function(_plain_password),
                core_schema.no_info_plain_validator_function(check),
                core_schema.no_info_plain_validator_function(finish),
            ]
        )
        json_schema = core_schema.chain_schema(
            [
                core_schema.str_schema(),
                core_schema.no_info_plain_validator_function(check),
                core_schema.no_info_plain_validator_function(finish),
            ]
        )
        return core_schema.json_or_python_schema(
            python_schema=python_schema,
            json_schema=json_schema,
        )

    @classmethod
    def __get_pydantic_json_schema__(
        cls,
        _core_schema: CoreSchema,
        _handler: GetJsonSchemaHandler,
    ) -> dict[str, Any]:
        return {"type": "string", "format": "password", "writeOnly": True}


def make_safe_password(
    *,
    threshold: int = 1,
    ntlm: bool = False,
    pad: bool = True,
    fail_open: bool = False,
    client: PasswordChecker | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> type[SafePassword]:
    """Return a ``SafePassword`` subclass with the given breach-check options."""
    _validate_threshold(threshold)
    return type(
        "SafePassword",
        (SafePassword,),
        {
            "_threshold": threshold,
            "_ntlm": ntlm,
            "_pad": pad,
            "_fail_open": fail_open,
            "_client": client,
            "_user_agent": user_agent,
            "__module__": __name__,
        },
    )
