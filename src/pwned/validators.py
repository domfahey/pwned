from __future__ import annotations

import asyncio
from collections.abc import Callable
from enum import StrEnum
from typing import Annotated, Any

from pydantic import GetCoreSchemaHandler, GetJsonSchemaHandler, SecretStr
from pydantic_core import CoreSchema, PydanticCustomError, core_schema

from pwned.client import HIBPError
from pwned.config import DEFAULT_USER_AGENT
from pwned.models import PasswordChecker
from pwned.offline import OfflinePasswordsClient
from pwned.passwords import AsyncPwnedPasswordsClient, PwnedPasswordsClient


def _validate_threshold(threshold: int) -> None:
    if threshold < 1:
        raise ValueError("threshold must be at least 1")


def _is_bloom_filter(client: object) -> bool:
    return isinstance(client, OfflinePasswordsClient) and client.format == "bloom"


def _validate_options(threshold: int, *, ntlm: bool, client: object) -> None:
    _validate_threshold(threshold)
    if isinstance(client, OfflinePasswordsClient):
        client._resolve_ntlm(ntlm)
    if threshold > 1 and _is_bloom_filter(client):
        raise ValueError("A Bloom filter has no breach counts, so threshold must be 1")


class _BreachedPasswordError(ValueError):
    """A lookup found the password, as opposed to some other ``ValueError``."""


def _check_breach_count(password: str, count: int, threshold: int, client: object) -> str:
    if count >= threshold:
        if _is_bloom_filter(client):
            raise _BreachedPasswordError("Password appears in a list of breached passwords.")
        raise _BreachedPasswordError(f"Password has appeared {count:,} times in data breaches.")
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
    _validate_options(threshold, ntlm=ntlm, client=client)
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
    return _check_breach_count(password, count, threshold, client)


async def _async_check_password(
    client: AsyncPwnedPasswordsClient | OfflinePasswordsClient,
    password: str,
    *,
    ntlm: bool,
    pad: bool = True,
) -> int:
    if isinstance(client, OfflinePasswordsClient):
        return await asyncio.to_thread(client.check_password, password, ntlm=ntlm, pad=pad)
    return await client.check_password(password, ntlm=ntlm, pad=pad)


async def async_validate_password_not_pwned(
    password: str,
    *,
    threshold: int = 1,
    ntlm: bool = False,
    pad: bool = True,
    fail_open: bool = False,
    client: AsyncPwnedPasswordsClient | OfflinePasswordsClient | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> str:
    """Asynchronously validate that a password has appeared fewer than `threshold` times.

    An offline client is read in a worker thread, so a slow disk does not block the event loop.
    """
    _validate_options(threshold, ntlm=ntlm, client=client)
    try:
        if client is not None:
            count = await _async_check_password(client, password, ntlm=ntlm, pad=pad)
        else:
            async with AsyncPwnedPasswordsClient(user_agent=user_agent) as owned_client:
                count = await owned_client.check_password(password, ntlm=ntlm, pad=pad)
    except HIBPError:
        if fail_open:
            return password
        raise
    return _check_breach_count(password, count, threshold, client)


class PasswordStatus(StrEnum):
    """What a lookup says about a password."""

    NOT_FOUND = "not_found"
    BREACHED = "breached"
    UNKNOWN = "unknown"
    """The lookup failed, so the password may or may not be breached."""


# Failures of one lookup. ValueError is a password that cannot be encoded: the options have
# been checked by then.
_LOOKUP_ERRORS = (HIBPError, OSError, ValueError)


def _status(count: int, threshold: int) -> PasswordStatus:
    return PasswordStatus.BREACHED if count >= threshold else PasswordStatus.NOT_FOUND


def password_status(
    password: str, *, client: PasswordChecker, threshold: int = 1, ntlm: bool = False
) -> PasswordStatus:
    """Return whether a password is breached, for checks at login.

    Call it only after the password is confirmed to be correct. A failed lookup returns
    ``UNKNOWN`` instead of raising, so that it never stops a login. Options that the client
    does not support raise ``ValueError``. Create ``client`` once, with a short ``timeout``.
    """
    _validate_options(threshold, ntlm=ntlm, client=client)
    try:
        count = client.check_password(password, ntlm=ntlm)
    except _LOOKUP_ERRORS:
        return PasswordStatus.UNKNOWN
    return _status(count, threshold)


async def async_password_status(
    password: str,
    *,
    client: AsyncPwnedPasswordsClient | OfflinePasswordsClient,
    threshold: int = 1,
    ntlm: bool = False,
) -> PasswordStatus:
    """Asynchronous version of ``password_status``.

    An offline client is read in a worker thread, so a slow disk does not block the event loop.
    """
    _validate_options(threshold, ntlm=ntlm, client=client)
    try:
        count = await _async_check_password(client, password, ntlm=ntlm)
    except _LOOKUP_ERRORS:
        return PasswordStatus.UNKNOWN
    return _status(count, threshold)


def make_password_validator(
    *,
    threshold: int = 1,
    ntlm: bool = False,
    pad: bool = True,
    fail_open: bool = False,
    client: PasswordChecker | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> Callable[[str], str]:
    """Return a single-argument password validator callable for frameworks like Pydantic.

    Pydantic includes the submitted password in its errors; use ``SafePassword`` to avoid that.
    """
    _validate_options(threshold, ntlm=ntlm, client=client)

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


_REDACTED = "**********"


class _HiddenRejectedPassword(str):
    """Stand-in recorded as ValidationError input so the submitted password is not echoed.

    A ``str`` so that error details stay JSON-encodable (FastAPI encodes them for 422 bodies).
    """

    error_type: str
    message: str

    def __new__(cls, error_type: str, message: str) -> _HiddenRejectedPassword:
        hidden = super().__new__(cls, _REDACTED)
        hidden.error_type = error_type
        hidden.message = message
        return hidden


def _plain_password(value: str | SecretStr) -> str:
    if isinstance(value, SecretStr):
        return value.get_secret_value()
    return value


class SafePasswordCheck:
    """Pydantic metadata that breach-checks a ``SecretStr`` field without echoing the input.

    Use as ``Annotated[SecretStr, SafePasswordCheck(threshold=2)]``. Set ``min_length`` and
    ``max_length`` here: a pydantic ``Field`` length constraint on the same field either echoes
    the password in its error or is ignored, depending on the pydantic version.

    ``fail_open`` accepts the password only when the lookup raises ``HIBPError``. A
    ``ValueError`` or ``AssertionError`` from the lookup other than a breach match rejects
    it as ``password_check_failed``, without the exception's message.
    """

    __slots__ = (
        "client",
        "fail_open",
        "max_length",
        "min_length",
        "ntlm",
        "pad",
        "threshold",
        "user_agent",
    )

    def __init__(
        self,
        *,
        threshold: int = 1,
        ntlm: bool = False,
        pad: bool = True,
        fail_open: bool = False,
        client: PasswordChecker | None = None,
        user_agent: str = DEFAULT_USER_AGENT,
        min_length: int | None = None,
        max_length: int | None = None,
    ) -> None:
        _validate_options(threshold, ntlm=ntlm, client=client)
        if min_length is not None and min_length < 0:
            raise ValueError("min_length must not be negative")
        if max_length is not None and max_length < (min_length or 0):
            raise ValueError("max_length must not be negative or less than min_length")
        # An unsendable header would otherwise fail every lookup, or pass them all under
        # fail_open. An injected client brings its own headers.
        if client is None and not (
            user_agent.isascii() and user_agent.isprintable() and user_agent == user_agent.strip()
        ):
            raise ValueError("user_agent must be printable ASCII without surrounding spaces")
        self.min_length = min_length
        self.max_length = max_length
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
        def check(password: str) -> str:
            if self.min_length is not None and len(password) < self.min_length:
                return _HiddenRejectedPassword(
                    "password_too_short",
                    f"Password must be at least {self.min_length} characters long.",
                )
            if self.max_length is not None and len(password) > self.max_length:
                return _HiddenRejectedPassword(
                    "password_too_long",
                    f"Password must be at most {self.max_length} characters long.",
                )
            try:
                password.encode("utf-16-le" if self.ntlm else "utf-8")
            except UnicodeError:
                # The codec's own message names the offending character and its position.
                return _HiddenRejectedPassword(
                    "password_not_encodable",
                    "Password contains characters that cannot be encoded.",
                )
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
            except _BreachedPasswordError as exc:
                return _HiddenRejectedPassword("password_breached", str(exc))
            except (ValueError, AssertionError):
                # Pydantic would turn these into errors that carry the message and the
                # input, and a client's message may contain the password.
                return _HiddenRejectedPassword(
                    "password_check_failed", "Password could not be checked."
                )
            return password

        def finish(value: str) -> SecretStr:
            if isinstance(value, _HiddenRejectedPassword):
                # Not a ValueError: pydantic would put the exception object in the error's
                # ``ctx``, which ``json.dumps`` cannot encode.
                raise PydanticCustomError(value.error_type, value.message)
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
        schema: dict[str, Any] = {"type": "string", "format": "password", "writeOnly": True}
        if self.min_length is not None:
            schema["minLength"] = self.min_length
        if self.max_length is not None:
            schema["maxLength"] = self.max_length
        return schema


SafePassword = Annotated[SecretStr, SafePasswordCheck()]
"""Pydantic/FastAPI password field that rejects breached passwords without echoing the input.

Errors raised by this field's own checks (breach lookup, ``min_length``/``max_length``)
record ``"**********"`` instead of the submitted password, including in ``errors()`` output.
Pydantic still records the input, password included, for type errors, errors on other fields
or in model validators, and any validator or constraint you add to this field, so strip
``input`` and ``ctx`` before returning errors to a client.
The validated value is a ``SecretStr``. For other options use
``Annotated[SecretStr, SafePasswordCheck(...)]``.
"""
