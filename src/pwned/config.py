from __future__ import annotations

import importlib
import os
import tempfile
from contextlib import suppress
from io import StringIO
from pathlib import Path
from typing import Any, Literal, Protocol, cast

from dotenv.parser import parse_stream
from pydantic import SecretStr, field_validator
from pydantic_settings import (
    BaseSettings,
    DotEnvSettingsSource,
    EnvSettingsSource,
    SettingsConfigDict,
)

DEFAULT_USER_AGENT = "pwned-cli"
KEYRING_SERVICE = "pwned"
KEYRING_USERNAME = "hibp_api_key"
ConfigBackend = Literal["file", "keyring"]
_API_KEY_ENV_VAR = "HIBP_API_KEY"
_KEYRING_INSTALL_HINT = "uv pip install 'pwned[keyring]'"
_MIN_MASKED_LENGTH = 9


class _KeyringModule(Protocol):
    def get_password(self, service_name: str, username: str) -> str | None: ...
    def set_password(self, service_name: str, username: str, password: str) -> None: ...
    def delete_password(self, service_name: str, username: str) -> None: ...


class CredentialError(ValueError):
    """A key, token or User-Agent cannot be used. The message never includes the value."""


def _clean_credential(value: str, label: str) -> str:
    """Strip a key or token and reject anything that is not visible ASCII."""
    cleaned = value.strip()
    if not cleaned:
        raise CredentialError(f"{label} must not be empty.")
    if not all("!" <= char <= "~" for char in cleaned):
        raise CredentialError(
            f"{label} must not contain whitespace, control or non-ASCII characters."
        )
    return cleaned


def _clean_api_key(api_key: str | None) -> str | None:
    """Clean an optional API key; a blank one means no key."""
    if api_key is None or not api_key.strip():
        return None
    return _clean_credential(api_key, "API key")


def _clean_user_agent(user_agent: str) -> str:
    """Strip a User-Agent and reject characters that cannot be sent in a header."""
    cleaned = user_agent.strip()
    if not (cleaned.isascii() and cleaned.isprintable()):
        raise CredentialError("User-Agent must be printable ASCII.")
    return cleaned


def _edit_api_key_binding(content: str, new_key: str | None) -> tuple[bool, str]:
    """Edit only real dotenv bindings, preserving comments and multiline values."""
    chunks: list[str] = []
    found = False
    for binding in parse_stream(StringIO(content)):
        original = binding.original.string
        if binding.key is None or binding.key.casefold() != _API_KEY_ENV_VAR.casefold():
            chunks.append(original)
            continue

        # The parser includes preceding blank lines in the binding.
        leading = original[: len(original) - len(original.lstrip())]
        chunks.append(leading.rstrip(" \t"))
        if new_key is not None and not found:
            chunks.append(f"{_API_KEY_ENV_VAR}={new_key}\n")
        found = True

    edited = "".join(chunks)
    if new_key is not None and not found:
        if edited and not edited.endswith(("\n", "\r")):
            edited += "\n"
        edited += f"{_API_KEY_ENV_VAR}={new_key}\n"
    return found, edited


def _import_keyring() -> _KeyringModule:
    return cast(_KeyringModule, importlib.import_module("keyring"))


def _require_keyring() -> _KeyringModule:
    try:
        return _import_keyring()
    except ImportError as exc:
        raise RuntimeError(
            f"keyring package is not installed. Install with: {_KEYRING_INSTALL_HINT}"
        ) from exc


def keyring_available() -> bool:
    """Return True if the optional keyring package can be imported."""
    try:
        _import_keyring()
    except ImportError:
        return False
    return True


def get_keyring_api_key() -> str | None:
    """Return the HIBP API key stored in the OS keyring, or None."""
    try:
        kr = _import_keyring()
    except ImportError:
        return None
    try:
        value = kr.get_password(KEYRING_SERVICE, KEYRING_USERNAME)
    except Exception:
        return None
    return (value.strip() or None) if value else None


def get_config_dir() -> Path:
    """Return the XDG config directory for pwned."""
    xdg_config_home = os.environ.get("XDG_CONFIG_HOME")
    if xdg_config_home:
        return Path(xdg_config_home) / "pwned"
    return Path.home() / ".config" / "pwned"


def get_config_file() -> Path:
    """Return the path to the persistent pwned .env config file."""
    return get_config_dir() / ".env"


def _write_env_file_atomic(target: Path, content: str) -> None:
    """Atomically write env file content with 0o600 permissions on POSIX."""
    fd, tmp_name = tempfile.mkstemp(
        dir=target.parent,
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
            tmp_file.write(content)
        if os.name == "posix":
            os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, target)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_name)
        raise


def save_api_key(api_key: str, *, path: Path | None = None) -> Path:
    """Persist HIBP_API_KEY to the config .env file with restrictive permissions."""
    api_key = _clean_credential(api_key, "API key")

    target = path or get_config_file()
    created_parent = not target.parent.exists()
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if created_parent and os.name == "posix":
        os.chmod(target.parent, 0o700)

    existing_content = target.read_text(encoding="utf-8") if target.exists() else ""
    _, new_content = _edit_api_key_binding(existing_content, api_key)
    _write_env_file_atomic(target, new_content)
    return target


def clear_api_key(*, path: Path | None = None) -> bool:
    """Remove HIBP_API_KEY from the config .env file, deleting it if empty."""
    target = path or get_config_file()
    if not target.exists():
        return False

    content = target.read_text(encoding="utf-8")
    removed, remaining_content = _edit_api_key_binding(content, None)
    if not removed:
        return False

    if not remaining_content.strip():
        target.unlink()
        return True

    _write_env_file_atomic(target, remaining_content)
    return True


def save_api_key_keyring(api_key: str) -> None:
    """Persist HIBP_API_KEY to the OS keyring."""
    api_key = _clean_credential(api_key, "API key")
    kr = _require_keyring()
    kr.set_password(KEYRING_SERVICE, KEYRING_USERNAME, api_key)


def clear_api_key_keyring() -> bool:
    """Remove HIBP_API_KEY from the OS keyring, returning True if deleted."""
    kr = _require_keyring()
    if not kr.get_password(KEYRING_SERVICE, KEYRING_USERNAME):
        return False
    errors_mod = getattr(kr, "errors", None)
    delete_error = getattr(errors_mod, "PasswordDeleteError", None)
    try:
        kr.delete_password(KEYRING_SERVICE, KEYRING_USERNAME)
    except Exception as exc:
        if (
            isinstance(delete_error, type)
            and isinstance(exc, delete_error)
            and not kr.get_password(KEYRING_SERVICE, KEYRING_USERNAME)
        ):
            return False
        raise
    return True


def mask_api_key(api_key: str | None) -> str:
    """Return a masked representation of an API key for display."""
    if not api_key:
        return "(not set)"
    if len(api_key) < _MIN_MASKED_LENGTH:
        return "****"
    return f"{api_key[:4]}...{api_key[-4:]}"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="HIBP_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    api_key: SecretStr | None = None
    user_agent: str = DEFAULT_USER_AGENT

    @field_validator("api_key", mode="before")
    @classmethod
    def _strip_api_key(cls, v: object) -> object:
        # Only strip here: a ValidationError would echo the value.
        if isinstance(v, SecretStr):
            v = v.get_secret_value()
        if isinstance(v, str):
            return v.strip() or None
        return v

    @field_validator("user_agent", mode="before")
    @classmethod
    def _empty_user_agent_to_default(cls, v: object) -> object:
        if isinstance(v, str):
            return v.strip() or DEFAULT_USER_AGENT
        return v

    def get_api_key(self) -> str | None:
        """Return the plaintext API key, or None."""
        return self.api_key.get_secret_value() if self.api_key else None


def _dotenv_has_api_key(path: Path) -> tuple[bool, bool]:
    """Return (is_defined, is_non_empty) for HIBP_API_KEY in a dotenv file."""
    values = DotEnvSettingsSource(Settings, env_file=path, env_file_encoding="utf-8")()
    if "api_key" not in values:
        return False, False
    return True, bool((values["api_key"] or "").strip())


def get_api_key_source(
    *,
    api_key: str | None = None,
) -> Literal["cli", "env", "dotenv", "xdg", "keyring", "none"]:
    """Return the active HIBP API key source according to precedence."""
    if api_key is not None:
        return "cli" if api_key.strip() else "none"
    env = EnvSettingsSource(Settings)()
    if "api_key" in env:
        return "env" if env["api_key"].strip() else "none"

    cwd_defined, cwd_non_empty = _dotenv_has_api_key(Path(".env"))
    if cwd_defined:
        if cwd_non_empty:
            return "dotenv"
    else:
        try:
            xdg_file: Path | None = get_config_file()
        except RuntimeError:
            xdg_file = None
        if xdg_file is not None:
            _, xdg_non_empty = _dotenv_has_api_key(xdg_file)
            if xdg_non_empty:
                return "xdg"

    if get_keyring_api_key():
        return "keyring"
    return "none"


def load_settings(
    *,
    api_key: str | None = None,
    user_agent: str | None = None,
) -> Settings:
    env_files: Path | tuple[Path, Path]
    try:
        env_files = (get_config_file(), Path(".env"))
    except RuntimeError:
        env_files = Path(".env")
    kwargs: dict[str, Any] = {"_env_file": env_files}
    if api_key is not None:
        kwargs["api_key"] = SecretStr(api_key) if api_key else None
    if user_agent is not None:
        kwargs["user_agent"] = user_agent
    settings = Settings(**kwargs)
    if (
        api_key is None
        and settings.api_key is None
        and "api_key" not in EnvSettingsSource(Settings)()
    ):
        keyring_key = get_keyring_api_key()
        if keyring_key:
            return settings.model_copy(update={"api_key": SecretStr(keyring_key)})
    return settings
