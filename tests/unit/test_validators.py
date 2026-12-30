from __future__ import annotations

import asyncio
import hashlib
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Annotated, Any
from unittest.mock import patch

import httpx
import pytest
from pydantic import AfterValidator, BaseModel, SecretStr, ValidationError, create_model
from pytest_httpx import HTTPXMock

from pwned.client import HIBPError
from pwned.passwords import AsyncPwnedPasswordsClient, PwnedPasswordsClient
from pwned.validators import (
    SafePassword,
    SafePasswordCheck,
    async_validate_password_not_pwned,
    make_password_validator,
    validate_password_not_pwned,
)

# The service never returns an empty range; a padded one has rows with a count of 0.
CLEAN_RANGE = "0" * 35 + ":0\n"

PWNED_PW_BASE = "https://api.pwnedpasswords.com"


def test_malformed_success_is_a_lookup_failure(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(html="<html>Maintenance</html>")
    with pytest.raises(HIBPError):
        validate_password_not_pwned("synthetic", fail_open=False)


class _FakeChecker:
    def __init__(self, count: int = 0, error: Exception | None = None) -> None:
        self.count = count
        self.error = error
        self.calls: list[tuple[str, bool, bool]] = []
        self.closed = False

    def check_password(
        self,
        password: str,
        *,
        ntlm: bool = False,
        pad: bool = False,
    ) -> int:
        self.calls.append((password, ntlm, pad))
        if self.error is not None:
            raise self.error
        return self.count

    def check_hash(
        self,
        hash_hex: str,
        *,
        ntlm: bool = False,
        pad: bool = False,
    ) -> int:
        return self.count

    def close(self) -> None:
        self.closed = True


def _sha1_parts(password: str) -> tuple[str, str]:
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


class TestValidatePasswordNotPwned:
    @pytest.mark.parametrize("bad_threshold", [0, -1, -10])
    def test_invalid_threshold_raises(self, bad_threshold: int) -> None:
        checker = _FakeChecker(count=0)
        with pytest.raises(ValueError, match="threshold"):
            validate_password_not_pwned("secret", threshold=bad_threshold, client=checker)
        assert checker.calls == []

    def test_clean_password_returns_password_and_forwards_flags(self) -> None:
        checker = _FakeChecker(count=0)
        result = validate_password_not_pwned(
            "correct-horse-battery",
            ntlm=True,
            pad=False,
            client=checker,
        )
        assert result == "correct-horse-battery"
        assert checker.calls == [("correct-horse-battery", True, False)]
        assert checker.closed is False

    def test_pwned_password_raises_value_error_with_formatted_count(self) -> None:
        checker = _FakeChecker(count=12345)
        with pytest.raises(
            ValueError,
            match=r"^Password has appeared 12,345 times in data breaches\.$",
        ):
            validate_password_not_pwned("password", client=checker)
        assert checker.calls == [("password", False, True)]

    def test_threshold_boundary(self) -> None:
        below = _FakeChecker(count=4)
        assert validate_password_not_pwned("pw", threshold=5, client=below) == "pw"

        at_limit = _FakeChecker(count=5)
        with pytest.raises(
            ValueError,
            match=r"^Password has appeared 5 times in data breaches\.$",
        ):
            validate_password_not_pwned("pw", threshold=5, client=at_limit)

    def test_hibp_error_fail_closed_reraises(self) -> None:
        checker = _FakeChecker(error=HIBPError("HTTP 503"))
        with pytest.raises(HIBPError, match="HTTP 503"):
            validate_password_not_pwned("pw", client=checker)

    def test_hibp_error_fail_open_returns_password(self) -> None:
        checker = _FakeChecker(error=HIBPError("timeout"))
        assert validate_password_not_pwned("pw", fail_open=True, client=checker) == "pw"

    def test_creates_and_closes_client_when_none_provided(self, httpx_mock: HTTPXMock) -> None:
        prefix, suffix = _sha1_parts("hunter2")
        httpx_mock.add_response(
            url=f"{PWNED_PW_BASE}/range/{prefix}",
            text=f"{suffix}:42\r\n",
        )
        close_calls = 0
        original_close = PwnedPasswordsClient.close

        def spy_close(self: PwnedPasswordsClient) -> None:
            nonlocal close_calls
            close_calls += 1
            original_close(self)

        with (
            patch.object(PwnedPasswordsClient, "close", spy_close),
            pytest.raises(
                ValueError,
                match=r"^Password has appeared 42 times in data breaches\.$",
            ),
        ):
            validate_password_not_pwned("hunter2", user_agent="my-app/1.0")

        assert close_calls == 1
        req = httpx_mock.get_request()
        assert req is not None
        assert req.headers["user-agent"] == "my-app/1.0"
        assert req.headers["add-padding"] == "true"

    def test_closes_owned_client_when_hibp_error_raised(self, httpx_mock: HTTPXMock) -> None:
        prefix, _ = _sha1_parts("hunter2")
        httpx_mock.add_response(
            url=f"{PWNED_PW_BASE}/range/{prefix}",
            status_code=500,
            is_reusable=True,
        )
        close_calls = 0
        original_close = PwnedPasswordsClient.close

        def spy_close(self: PwnedPasswordsClient) -> None:
            nonlocal close_calls
            close_calls += 1
            original_close(self)

        with (
            patch.object(PwnedPasswordsClient, "close", spy_close),
            pytest.raises(HIBPError, match="HTTP 500"),
        ):
            validate_password_not_pwned("hunter2")

        assert close_calls == 1


class TestAsyncValidatePasswordNotPwned:
    @pytest.mark.parametrize("bad_threshold", [0, -3])
    def test_invalid_threshold_raises(self, bad_threshold: int) -> None:
        async def _run() -> None:
            with pytest.raises(ValueError, match="threshold"):
                await async_validate_password_not_pwned("secret", threshold=bad_threshold)

        asyncio.run(_run())

    def test_clean_and_pwned_with_injected_client(self, httpx_mock: HTTPXMock) -> None:
        prefix, suffix = _sha1_parts("password123")
        httpx_mock.add_response(
            url=f"{PWNED_PW_BASE}/range/{prefix}",
            text=f"{suffix}:3\r\n",
        )
        httpx_mock.add_response(
            url=f"{PWNED_PW_BASE}/range/{prefix}",
            text=f"{suffix}:3\r\n",
        )

        async def _run() -> None:
            async with AsyncPwnedPasswordsClient(user_agent="injected") as client:
                assert (
                    await async_validate_password_not_pwned(
                        "password123",
                        threshold=4,
                        pad=False,
                        client=client,
                    )
                    == "password123"
                )
                with pytest.raises(
                    ValueError,
                    match=r"^Password has appeared 3 times in data breaches\.$",
                ):
                    await async_validate_password_not_pwned(
                        "password123",
                        threshold=3,
                        client=client,
                    )

        asyncio.run(_run())
        reqs = httpx_mock.get_requests()
        assert "add-padding" not in reqs[0].headers
        assert reqs[1].headers["add-padding"] == "true"

    def test_hibp_error_fail_open_and_fail_closed(self, httpx_mock: HTTPXMock) -> None:
        prefix, _ = _sha1_parts("pw")
        for _ in range(3):
            httpx_mock.add_response(url=f"{PWNED_PW_BASE}/range/{prefix}", status_code=503)
        httpx_mock.add_exception(httpx.ConnectError("offline"), is_reusable=True)

        async def _run() -> None:
            async with AsyncPwnedPasswordsClient(user_agent="test") as client:
                with pytest.raises(HIBPError, match="HTTP 503"):
                    await async_validate_password_not_pwned("pw", client=client)
                assert (
                    await async_validate_password_not_pwned(
                        "pw",
                        fail_open=True,
                        client=client,
                    )
                    == "pw"
                )

        asyncio.run(_run())

    def test_creates_and_closes_async_client_when_none_provided(
        self, httpx_mock: HTTPXMock
    ) -> None:
        prefix, _ = _sha1_parts("clean-pw")
        httpx_mock.add_response(url=f"{PWNED_PW_BASE}/range/{prefix}", text=CLEAN_RANGE)
        aclose_calls = 0
        original_aclose = AsyncPwnedPasswordsClient.aclose

        async def spy_aclose(self: AsyncPwnedPasswordsClient) -> None:
            nonlocal aclose_calls
            aclose_calls += 1
            await original_aclose(self)

        async def _run() -> None:
            with patch.object(AsyncPwnedPasswordsClient, "aclose", spy_aclose):
                result = await async_validate_password_not_pwned(
                    "clean-pw",
                    user_agent="async-app/2.0",
                )
                assert result == "clean-pw"

        asyncio.run(_run())
        assert aclose_calls == 1
        req = httpx_mock.get_request()
        assert req is not None
        assert req.headers["user-agent"] == "async-app/2.0"
        assert req.headers["add-padding"] == "true"


class TestMakePasswordValidator:
    @pytest.mark.parametrize("bad_threshold", [0, -1])
    def test_validates_threshold_eagerly(self, bad_threshold: int) -> None:
        with pytest.raises(ValueError, match="threshold"):
            make_password_validator(threshold=bad_threshold)

    def test_pydantic_after_validator_integration(self) -> None:
        clean_checker = _FakeChecker(count=1)
        pwned_checker = _FakeChecker(count=1500)
        error_checker = _FakeChecker(error=HIBPError("network down"))

        class CleanModel(BaseModel):
            password: Annotated[
                str,
                AfterValidator(make_password_validator(threshold=2, client=clean_checker)),
            ]

        class PwnedModel(BaseModel):
            password: Annotated[
                str,
                AfterValidator(
                    make_password_validator(
                        threshold=2,
                        ntlm=True,
                        pad=False,
                        client=pwned_checker,
                    )
                ),
            ]

        class FailOpenModel(BaseModel):
            password: Annotated[
                str,
                AfterValidator(make_password_validator(fail_open=True, client=error_checker)),
            ]

        class FailClosedModel(BaseModel):
            password: Annotated[
                str,
                AfterValidator(make_password_validator(fail_open=False, client=error_checker)),
            ]

        acceptable = "acceptable-pw"
        model = CleanModel(password=acceptable)
        assert model.password == acceptable
        assert clean_checker.calls == [(acceptable, False, True)]

        with pytest.raises(ValidationError) as exc_info:
            PwnedModel(password="bad-pw")
        assert "Password has appeared 1,500 times in data breaches." in str(exc_info.value)
        assert pwned_checker.calls == [("bad-pw", True, False)]

        offline_ok = "offline-ok"
        open_model = FailOpenModel(password=offline_ok)
        assert open_model.password == offline_ok

        with pytest.raises(HIBPError, match="network down"):
            FailClosedModel(password="offline-fail")


def _assert_password_hidden(exc: ValidationError, plaintext: str) -> None:
    assert plaintext not in str(exc)
    assert plaintext not in str(exc.errors())  # errors() includes input by default
    assert plaintext not in exc.json()


def _fastapi_jsonable(obj: Any) -> Any:
    """Encode the way FastAPI's ``jsonable_encoder`` does for the default 422 body."""
    if isinstance(obj, str | int | float | type(None)):
        return obj
    if isinstance(obj, dict):
        return {_fastapi_jsonable(k): _fastapi_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list | tuple | set | frozenset):
        return [_fastapi_jsonable(item) for item in obj]
    try:
        data = dict(obj)
    except Exception as dict_error:
        try:
            data = vars(obj)
        except Exception as vars_error:
            raise ValueError([dict_error, vars_error]) from vars_error
    return _fastapi_jsonable(data)


def _rejection(model_cls: type[BaseModel], data: dict[str, Any]) -> ValidationError:
    with pytest.raises(ValidationError) as exc_info:
        model_cls.model_validate(data)
    return exc_info.value


def _signup_model(password_type: Any) -> type[BaseModel]:
    return create_model("SignupModel", password=(password_type, ...))


def _safe_password(**options: Any) -> Any:
    return Annotated[SecretStr, SafePasswordCheck(**options)]


# The documented customization pattern, at module level so `mypy --strict` checks it.
StrictPassword = Annotated[SecretStr, SafePasswordCheck(threshold=2, client=_FakeChecker(count=1))]


class StrictSignupRequest(BaseModel):
    email: str
    password: StrictPassword


def _model_password(model: BaseModel) -> SecretStr:
    password = model.model_dump()["password"]
    assert isinstance(password, SecretStr)
    return password


def _run_documented_handler(errors: list[Any]) -> tuple[int, str]:
    """Execute the FastAPI snippet in docs/python-api.md against stand-ins for FastAPI."""
    docs = (Path(__file__).parents[2] / "docs" / "python-api.md").read_text(encoding="utf-8")
    (snippet,) = [
        block
        for block in re.findall(r"^```python\n(.*?)^```$", docs, re.DOTALL | re.MULTILINE)
        if "@app.exception_handler(RequestValidationError)" in block
    ]
    handlers: dict[type, Callable[..., Any]] = {}

    class FastAPI:
        def exception_handler(self, exc_class: type) -> Callable[..., Any]:
            return lambda handler: handlers.setdefault(exc_class, handler)

    class RequestValidationError(Exception):
        def errors(self) -> list[Any]:
            return errors

    class JSONResponse:
        def __init__(self, status_code: int, content: Any) -> None:
            self.status_code = status_code
            self.body = json.dumps(content)

    stubs: dict[str, dict[str, Any]] = {
        "fastapi": {"FastAPI": FastAPI, "Request": object},
        "fastapi.exceptions": {"RequestValidationError": RequestValidationError},
        "fastapi.responses": {"JSONResponse": JSONResponse},
    }
    modules = {name: ModuleType(name) for name in stubs}
    for name, attributes in stubs.items():
        for attribute, value in attributes.items():
            setattr(modules[name], attribute, value)
    with patch.dict(sys.modules, modules):
        exec(compile(snippet, "docs/python-api.md", "exec"), {})  # noqa: S102
    handler = handlers[RequestValidationError]
    response = asyncio.run(handler(object(), RequestValidationError()))
    return response.status_code, response.body


class TestSafePassword:
    @pytest.mark.parametrize("bad_threshold", [0, -1])
    def test_check_validates_threshold_eagerly(self, bad_threshold: int) -> None:
        with pytest.raises(ValueError, match="threshold"):
            SafePasswordCheck(threshold=bad_threshold)

    def test_documented_customization_pattern(self) -> None:
        import pwned

        assert pwned.SafePasswordCheck is SafePasswordCheck
        assert "SafePasswordCheck" in pwned.__all__
        assert not hasattr(pwned, "make_safe_password")
        request = StrictSignupRequest(email="a@example.com", password=SecretStr("seen-once"))
        secret: SecretStr = request.password
        assert secret.get_secret_value() == "seen-once"

    def test_clean_password_returns_secret_str(self) -> None:
        checker = _FakeChecker(count=0)
        model_cls = _signup_model(_safe_password(client=checker))
        model = model_cls.model_validate({"password": "correct-horse-battery"})
        password = _model_password(model)
        assert password.get_secret_value() == "correct-horse-battery"
        assert "correct-horse-battery" not in repr(model)
        assert "correct-horse-battery" not in model.model_dump_json()
        assert checker.calls == [("correct-horse-battery", False, True)]

    def test_accepts_secret_str_input(self) -> None:
        checker = _FakeChecker(count=0)
        model_cls = _signup_model(_safe_password(client=checker))
        model = model_cls.model_validate({"password": SecretStr("correct-horse-battery")})
        assert _model_password(model).get_secret_value() == "correct-horse-battery"

    def test_clean_password_that_looks_redacted_is_accepted(self) -> None:
        checker = _FakeChecker(count=0)
        model_cls = _signup_model(_safe_password(client=checker))
        model = model_cls.model_validate({"password": "**********"})
        assert _model_password(model).get_secret_value() == "**********"

    def test_pwned_password_is_omitted_from_validation_errors(self) -> None:
        plaintext = "unique-pwned-password-xyz"
        checker = _FakeChecker(count=1500)
        model_cls = _signup_model(_safe_password(threshold=2, ntlm=True, pad=False, client=checker))
        with pytest.raises(ValidationError) as exc_info:
            model_cls.model_validate({"password": plaintext})
        _assert_password_hidden(exc_info.value, plaintext)
        assert "Password has appeared 1,500 times in data breaches." in str(exc_info.value)
        assert checker.calls == [(plaintext, True, False)]

    def test_pwned_secret_str_input_is_omitted_from_validation_errors(self) -> None:
        plaintext = "unique-pwned-password-xyz"
        checker = _FakeChecker(count=3)
        model_cls = _signup_model(_safe_password(client=checker))
        with pytest.raises(ValidationError) as exc_info:
            model_cls.model_validate({"password": SecretStr(plaintext)})
        _assert_password_hidden(exc_info.value, plaintext)

    def test_json_body_pwned_password_is_omitted_from_validation_errors(self) -> None:
        plaintext = "unique-pwned-password-xyz"
        checker = _FakeChecker(count=9)
        model_cls = _signup_model(_safe_password(client=checker))
        with pytest.raises(ValidationError) as exc_info:
            model_cls.model_validate_json(f'{{"password":"{plaintext}"}}')
        _assert_password_hidden(exc_info.value, plaintext)

    def test_rejection_errors_are_json_encodable(self) -> None:
        plaintext = "unique-pwned-password-xyz"
        model_cls = _signup_model(_safe_password(client=_FakeChecker(count=7)))
        exc = _rejection(model_cls, {"password": plaintext})
        errors = exc.errors()
        assert errors[0]["type"] == "password_breached"
        assert errors[0]["msg"] == "Password has appeared 7 times in data breaches."
        assert errors[0]["input"] == "**********"

        for body in (
            json.dumps(errors),
            json.dumps(exc.errors(include_url=False)),
            exc.json(),
            json.dumps(_fastapi_jsonable(errors)),
        ):
            assert plaintext not in body
            assert json.loads(body)[0]["input"] == "**********"

    def test_min_length_rejects_without_lookup_or_echo(self) -> None:
        plaintext = "short-pw"
        checker = _FakeChecker(count=0)
        model_cls = _signup_model(_safe_password(min_length=12, client=checker))
        exc = _rejection(model_cls, {"password": plaintext})
        _assert_password_hidden(exc, plaintext)
        assert plaintext not in json.dumps(exc.errors())
        assert exc.errors()[0]["type"] == "password_too_short"
        assert exc.errors()[0]["msg"] == "Password must be at least 12 characters long."
        assert checker.calls == []

    def test_max_length_rejects_without_lookup_or_echo(self) -> None:
        plaintext = "much-too-long-password"
        checker = _FakeChecker(count=0)
        model_cls = _signup_model(_safe_password(max_length=10, client=checker))
        exc = _rejection(model_cls, {"password": SecretStr(plaintext)})
        _assert_password_hidden(exc, plaintext)
        assert plaintext not in json.dumps(exc.errors())
        assert exc.errors()[0]["type"] == "password_too_long"
        assert exc.errors()[0]["msg"] == "Password must be at most 10 characters long."
        assert checker.calls == []

    def test_length_bounds_are_inclusive_and_apply_to_json_input(self) -> None:
        checker = _FakeChecker(count=0)
        model_cls = _signup_model(_safe_password(min_length=4, max_length=6, client=checker))
        for accepted in ("abcd", "abcdef"):
            model = model_cls.model_validate_json(json.dumps({"password": accepted}))
            assert _model_password(model).get_secret_value() == accepted
        for rejected in ("abc", "abcdefg"):
            with pytest.raises(ValidationError) as exc_info:
                model_cls.model_validate_json(json.dumps({"password": rejected}))
            _assert_password_hidden(exc_info.value, f'"{rejected}"')

    @pytest.mark.parametrize(
        "options",
        [{"min_length": -1}, {"max_length": -1}, {"min_length": 9, "max_length": 8}],
    )
    def test_check_validates_length_bounds_eagerly(self, options: dict[str, Any]) -> None:
        with pytest.raises(ValueError, match="length"):
            SafePasswordCheck(**options)

    def test_unencodable_password_gets_a_fixed_message(self) -> None:
        plaintext = "abc\udc9fdef"
        exc = _rejection(_signup_model(SafePassword), {"password": plaintext})
        assert exc.errors()[0]["type"] == "password_not_encodable"
        assert exc.errors()[0]["msg"] == "Password contains characters that cannot be encoded."
        assert exc.errors()[0]["input"] == "**********"
        text = str(exc) + exc.json() + json.dumps(exc.errors())
        assert "udc9f" not in text
        assert "position" not in text

    def test_documented_handler_hides_password_in_other_fields_errors(self) -> None:
        # Pydantic records the whole input for a sibling field's error. Run the FastAPI
        # handler exactly as documented.
        plaintext = "clean-but-secret-password"
        exc = _rejection(StrictSignupRequest, {"password": plaintext})
        assert exc.errors()[0]["type"] == "missing"
        assert plaintext in json.dumps(exc.errors())
        status_code, body = _run_documented_handler(exc.errors())
        assert status_code == 422
        assert plaintext not in body
        assert json.loads(body)["detail"][0]["type"] == "missing"

    @pytest.mark.parametrize("fail_open", [False, True])
    @pytest.mark.parametrize(
        "error_factory",
        [
            lambda pw: ValueError(f"cannot parse {pw}"),
            lambda pw: json.JSONDecodeError(f"cannot parse {pw}", pw, 0),
            lambda pw: AssertionError(f"cannot parse {pw}"),
            lambda pw: UnicodeEncodeError("latin-1", pw, 0, 1, f"cannot encode {pw}"),
        ],
        ids=["value", "json", "assertion", "unicode"],
    )
    def test_other_lookup_errors_are_not_breaches_and_are_not_copied(
        self, error_factory: Callable[[str], Exception], fail_open: bool
    ) -> None:
        plaintext = "unique-unparsed-password"
        checker = _FakeChecker(error=error_factory(plaintext))
        model_cls = _signup_model(_safe_password(fail_open=fail_open, client=checker))
        exc = _rejection(model_cls, {"password": plaintext})
        assert exc.errors()[0]["type"] == "password_check_failed"
        assert exc.errors()[0]["msg"] == "Password could not be checked."
        _assert_password_hidden(exc, plaintext)

    @pytest.mark.parametrize("user_agent", ["Café-app", "app\n1.0", " app", "app "])
    def test_check_rejects_unsendable_user_agent_eagerly(self, user_agent: str) -> None:
        with pytest.raises(ValueError, match="user_agent"):
            SafePasswordCheck(user_agent=user_agent)

    def test_user_agent_is_ignored_with_an_injected_client(self) -> None:
        model_cls = _signup_model(_safe_password(user_agent="Café-app", client=_FakeChecker()))
        model = model_cls.model_validate({"password": "clean"})
        assert _model_password(model).get_secret_value() == "clean"

    def test_fail_open_accepts_password_when_lookup_fails(self) -> None:
        checker = _FakeChecker(error=HIBPError("network down"))
        model_cls = _signup_model(_safe_password(fail_open=True, client=checker))
        model = model_cls.model_validate({"password": "offline-ok"})
        assert _model_password(model).get_secret_value() == "offline-ok"

    def test_fail_closed_reraises_lookup_errors(self) -> None:
        checker = _FakeChecker(error=HIBPError("network down"))
        model_cls = _signup_model(_safe_password(fail_open=False, client=checker))
        with pytest.raises(HIBPError, match="network down"):
            model_cls.model_validate({"password": "offline-fail"})

    def test_json_schema_marks_password_write_only(self) -> None:
        model_cls = _signup_model(SafePassword)
        schema = model_cls.model_json_schema()
        assert schema["properties"]["password"]["format"] == "password"
        assert schema["properties"]["password"]["writeOnly"] is True

    def test_json_schema_includes_length_limits(self) -> None:
        model_cls = _signup_model(_safe_password(min_length=12, max_length=128))
        password_schema = model_cls.model_json_schema()["properties"]["password"]
        assert password_schema["minLength"] == 12
        assert password_schema["maxLength"] == 128
        default_schema = _signup_model(SafePassword).model_json_schema()
        assert "minLength" not in default_schema["properties"]["password"]
        assert "maxLength" not in default_schema["properties"]["password"]

    def test_default_type_uses_range_lookup(self, httpx_mock: HTTPXMock) -> None:
        clean = "clean-safe-password"
        pwned = "unique-pwned-password-xyz"
        clean_prefix, _ = _sha1_parts(clean)
        pwned_prefix, pwned_suffix = _sha1_parts(pwned)
        httpx_mock.add_response(url=f"{PWNED_PW_BASE}/range/{clean_prefix}", text=CLEAN_RANGE)
        httpx_mock.add_response(
            url=f"{PWNED_PW_BASE}/range/{pwned_prefix}",
            text=f"{pwned_suffix}:4\r\n",
        )

        class SignupForm(BaseModel):
            password: SafePassword

        model = SignupForm.model_validate({"password": clean})
        assert model.password.get_secret_value() == clean

        with pytest.raises(ValidationError) as exc_info:
            SignupForm.model_validate({"password": pwned})
        _assert_password_hidden(exc_info.value, pwned)
        assert "Password has appeared 4 times in data breaches." in str(exc_info.value)
