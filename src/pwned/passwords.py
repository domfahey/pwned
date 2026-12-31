from __future__ import annotations

import asyncio
import hashlib
import time

import httpx

from pwned._parsers import _md4 as _md4
from pwned._parsers import _parse_range_response as _parse_range_response
from pwned.cache import ResponseCache, _service_cache_key
from pwned.client import (
    REQUEST_TIMEOUT,
    HIBPError,
    RateLimitError,
    _describe_request_error,
    _parse_raw_retry_after,
)
from pwned.config import DEFAULT_USER_AGENT, _clean_user_agent

BASE_URL = "https://api.pwnedpasswords.com"
_RETRY_DELAYS = (0.5, 1.0)  # one wait before each extra attempt at a range request
_MAX_RETRY_AFTER_WAIT = 5
_RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
# Module names so tests can replace the waits without patching time or asyncio.
_sleep = time.sleep
_async_sleep = asyncio.sleep


def _checked_base_url(base_url: str, *, has_client: bool) -> str:
    """Reject an unusable address now: under fail_open, failed lookups accept every password."""
    if has_client:
        if base_url != BASE_URL:
            raise ValueError("Set base_url on the client you pass, not here")
        return base_url
    try:
        url = httpx.URL(base_url)
    except httpx.InvalidURL:
        url = httpx.URL()
    if url.scheme not in ("http", "https") or not url.host or url.query or url.fragment:
        raise ValueError(
            "base_url must be an http:// or https:// address without a query or fragment"
        )
    return base_url


def _hash_password(password: str, *, ntlm: bool) -> str:
    """Return the uppercase SHA-1 or NTLM hex digest for a password."""
    try:
        if ntlm:
            return _ntlm_hash(password)
        return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # noqa: S324
    except UnicodeEncodeError:
        # The codec's error holds the whole password and quotes the offending character.
        raise ValueError("Password contains characters that cannot be encoded.") from None


def _validate_prefix(prefix: str) -> str:
    """Normalize and validate a 5-character hexadecimal hash prefix."""
    normalized = prefix.strip()
    if len(normalized) != 5 or any(ch not in "0123456789abcdefABCDEF" for ch in normalized):
        raise ValueError("Hash prefix must be exactly 5 hexadecimal characters")
    return normalized.upper()


def _validate_full_hash(hash_hex: str, *, ntlm: bool) -> str:
    """Normalize and validate a full SHA-1 (40-char) or NTLM (32-char) hex digest."""
    normalized = hash_hex.strip()
    expected_len = 32 if ntlm else 40
    if len(normalized) != expected_len or any(
        ch not in "0123456789abcdefABCDEF" for ch in normalized
    ):
        kind = "NTLM" if ntlm else "SHA-1"
        raise ValueError(f"{kind} hash must be exactly {expected_len} hexadecimal characters")
    return normalized.upper()


def _validate_threshold(threshold: int) -> None:
    if threshold < 1:
        raise ValueError("threshold must be at least 1")


def _build_range_request_args(*, ntlm: bool, pad: bool) -> tuple[dict[str, str], dict[str, str]]:
    headers: dict[str, str] = {}
    if pad:
        headers["Add-Padding"] = "true"
    params: dict[str, str] = {}
    if ntlm:
        params["mode"] = "ntlm"
    return headers, params


def _range_cache_key(base: httpx.URL, normalized_prefix: str, *, ntlm: bool) -> str:
    mode = "ntlm" if ntlm else "sha1"
    return _service_cache_key(
        f"pwnedpasswords:/range/{normalized_prefix}?mode={mode}", base, BASE_URL
    )


def _range_http_error(response: httpx.Response) -> HIBPError:
    message = f"HTTP {response.status_code}"
    if response.status_code == 429:
        return RateLimitError(message, retry_after=_parse_raw_retry_after(response))
    return HIBPError(message)


def _retry_delay(exc: httpx.HTTPError, attempt: int) -> float | None:
    """Return the seconds to wait before retrying a range request, or None to give up.

    Timeouts are not retried: web form validators would hang for several timeouts in a row.
    """
    if attempt >= len(_RETRY_DELAYS):
        return None
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        if status not in _RETRY_STATUSES:
            return None
        if status == 429:
            retry_after = _parse_raw_retry_after(exc.response)
            if retry_after is not None:
                return retry_after if retry_after <= _MAX_RETRY_AFTER_WAIT else None
    elif not isinstance(exc, (httpx.NetworkError, httpx.RemoteProtocolError)):
        return None
    return _RETRY_DELAYS[attempt]


class _MalformedRangeError(HIBPError):
    """A partial response can establish a positive match, never absence."""

    def __init__(self, text: str, *, suffix_length: int) -> None:
        super().__init__("Malformed password range response")
        self.matches = _parse_range_response(text, suffix_length=suffix_length, skip_invalid=True)


def _validated_range(text: str, *, ntlm: bool, base: httpx.URL) -> dict[str, int]:
    # Every range on the official service has matches, so an empty one means the lookup
    # failed. A self-hosted server with a partial dump can have empty ranges.
    if not text.strip() and base.host == httpx.URL(BASE_URL).host:
        raise HIBPError("Empty password range response")
    width = 27 if ntlm else 35
    try:
        return _parse_range_response(text, suffix_length=width)
    except ValueError as exc:
        raise _MalformedRangeError(text, suffix_length=width) from exc


def _cached_range(
    cache: ResponseCache, key: str, *, ntlm: bool, base: httpx.URL
) -> dict[str, int] | None:
    cached = cache.get(key)
    if cached is None:
        return None
    try:
        return _validated_range(cached.decode("utf-8"), ntlm=ntlm, base=base)
    except HIBPError:
        # Earlier versions cached unvalidated responses. Refetch to repair the entry.
        return None


class PwnedPasswordsClient:
    """Synchronous client for the HIBP Pwned Passwords k-anonymity range API.

    Set ``base_url`` to use another server with the same API, such as ``pwned serve``.
    """

    def __init__(
        self,
        user_agent: str = DEFAULT_USER_AGENT,
        *,
        base_url: str = BASE_URL,
        timeout: float = REQUEST_TIMEOUT,
        proxy: str | None = None,
        client: httpx.Client | None = None,
        cache: ResponseCache | None = None,
    ) -> None:
        base_url = _checked_base_url(base_url, has_client=client is not None)
        self._cache = cache
        self._owns_client = client is None
        if client is not None:
            self._client = client
        else:
            self._client = httpx.Client(
                base_url=base_url,
                headers={"User-Agent": _clean_user_agent(user_agent)},
                timeout=timeout,
                proxy=proxy,
            )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> PwnedPasswordsClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def get_password_range(
        self,
        prefix: str,
        *,
        ntlm: bool = False,
        pad: bool = True,
    ) -> dict[str, int]:
        """Fetch all compromised hash suffixes and counts matching a 5-char hex prefix."""
        normalized_prefix = _validate_prefix(prefix)
        if self._cache is not None:
            cache_key = _range_cache_key(self._client.base_url, normalized_prefix, ntlm=ntlm)
            cached = _cached_range(self._cache, cache_key, ntlm=ntlm, base=self._client.base_url)
            if cached is not None:
                return cached
        headers, params = _build_range_request_args(ntlm=ntlm, pad=pad)
        attempt = 0
        while True:
            try:
                resp = self._client.get(
                    f"/range/{normalized_prefix}",
                    headers=headers,
                    params=params,
                )
                resp.raise_for_status()
                break
            except httpx.HTTPStatusError as exc:
                delay = _retry_delay(exc, attempt)
                if delay is None:
                    raise _range_http_error(exc.response) from exc
            except httpx.RequestError as exc:
                delay = _retry_delay(exc, attempt)
                if delay is None:
                    detail, cause = _describe_request_error(exc)
                    raise HIBPError(f"Request failed: {detail}") from cause
            _sleep(delay)
            attempt += 1
        if resp.status_code != 200:
            raise _range_http_error(resp)
        counts = _validated_range(resp.text, ntlm=ntlm, base=self._client.base_url)
        if self._cache is not None:
            self._cache.set(cache_key, resp.text.encode("utf-8"))
        return counts

    def check_hash(
        self,
        hash_hex: str,
        *,
        ntlm: bool = False,
        pad: bool = True,
    ) -> int:
        """Return the breach prevalence count for a pre-hashed SHA-1 or NTLM hex digest."""
        normalized = _validate_full_hash(hash_hex, ntlm=ntlm)
        try:
            counts = self.get_password_range(normalized[:5], ntlm=ntlm, pad=pad)
        except _MalformedRangeError as exc:
            if normalized[5:] not in exc.matches:
                raise
            return exc.matches[normalized[5:]]
        return counts.get(normalized[5:], 0)

    def is_hash_pwned(
        self,
        hash_hex: str,
        *,
        threshold: int = 1,
        ntlm: bool = False,
        pad: bool = True,
    ) -> bool:
        """Return True if a pre-hashed digest appears at least `threshold` times in breaches."""
        _validate_threshold(threshold)
        return self.check_hash(hash_hex, ntlm=ntlm, pad=pad) >= threshold

    def check_password(
        self,
        password: str,
        *,
        ntlm: bool = False,
        pad: bool = True,
    ) -> int:
        """Return the breach prevalence count for a password (0 if not found)."""
        return self.check_hash(_hash_password(password, ntlm=ntlm), ntlm=ntlm, pad=pad)

    def is_pwned(
        self,
        password: str,
        *,
        threshold: int = 1,
        ntlm: bool = False,
        pad: bool = True,
    ) -> bool:
        """Return True if password appears at least `threshold` times in breaches."""
        _validate_threshold(threshold)
        return self.check_password(password, ntlm=ntlm, pad=pad) >= threshold


class AsyncPwnedPasswordsClient:
    """Asynchronous client for the HIBP Pwned Passwords k-anonymity range API.

    Set ``base_url`` to use another server with the same API, such as ``pwned serve``.
    """

    def __init__(
        self,
        user_agent: str = DEFAULT_USER_AGENT,
        *,
        base_url: str = BASE_URL,
        timeout: float = REQUEST_TIMEOUT,
        proxy: str | None = None,
        client: httpx.AsyncClient | None = None,
        cache: ResponseCache | None = None,
    ) -> None:
        base_url = _checked_base_url(base_url, has_client=client is not None)
        self._cache = cache
        self._owns_client = client is None
        if client is not None:
            self._client = client
        else:
            self._client = httpx.AsyncClient(
                base_url=base_url,
                headers={"User-Agent": _clean_user_agent(user_agent)},
                timeout=timeout,
                proxy=proxy,
            )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> AsyncPwnedPasswordsClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def get_password_range(
        self,
        prefix: str,
        *,
        ntlm: bool = False,
        pad: bool = True,
    ) -> dict[str, int]:
        """Fetch all compromised hash suffixes and counts matching a 5-char hex prefix."""
        normalized_prefix = _validate_prefix(prefix)
        if self._cache is not None:
            cache_key = _range_cache_key(self._client.base_url, normalized_prefix, ntlm=ntlm)
            cached = _cached_range(self._cache, cache_key, ntlm=ntlm, base=self._client.base_url)
            if cached is not None:
                return cached
        headers, params = _build_range_request_args(ntlm=ntlm, pad=pad)
        attempt = 0
        while True:
            try:
                resp = await self._client.get(
                    f"/range/{normalized_prefix}",
                    headers=headers,
                    params=params,
                )
                resp.raise_for_status()
                break
            except httpx.HTTPStatusError as exc:
                delay = _retry_delay(exc, attempt)
                if delay is None:
                    raise _range_http_error(exc.response) from exc
            except httpx.RequestError as exc:
                delay = _retry_delay(exc, attempt)
                if delay is None:
                    detail, cause = _describe_request_error(exc)
                    raise HIBPError(f"Request failed: {detail}") from cause
            await _async_sleep(delay)
            attempt += 1
        if resp.status_code != 200:
            raise _range_http_error(resp)
        counts = _validated_range(resp.text, ntlm=ntlm, base=self._client.base_url)
        if self._cache is not None:
            self._cache.set(cache_key, resp.text.encode("utf-8"))
        return counts

    async def check_hash(
        self,
        hash_hex: str,
        *,
        ntlm: bool = False,
        pad: bool = True,
    ) -> int:
        """Return the breach prevalence count for a pre-hashed SHA-1 or NTLM hex digest."""
        normalized = _validate_full_hash(hash_hex, ntlm=ntlm)
        try:
            counts = await self.get_password_range(normalized[:5], ntlm=ntlm, pad=pad)
        except _MalformedRangeError as exc:
            if normalized[5:] not in exc.matches:
                raise
            return exc.matches[normalized[5:]]
        return counts.get(normalized[5:], 0)

    async def is_hash_pwned(
        self,
        hash_hex: str,
        *,
        threshold: int = 1,
        ntlm: bool = False,
        pad: bool = True,
    ) -> bool:
        """Return True if a pre-hashed digest appears at least `threshold` times in breaches."""
        _validate_threshold(threshold)
        return await self.check_hash(hash_hex, ntlm=ntlm, pad=pad) >= threshold

    async def check_password(
        self,
        password: str,
        *,
        ntlm: bool = False,
        pad: bool = True,
    ) -> int:
        """Return the breach prevalence count for a password (0 if not found)."""
        return await self.check_hash(_hash_password(password, ntlm=ntlm), ntlm=ntlm, pad=pad)

    async def is_pwned(
        self,
        password: str,
        *,
        threshold: int = 1,
        ntlm: bool = False,
        pad: bool = True,
    ) -> bool:
        """Return True if password appears at least `threshold` times in breaches."""
        _validate_threshold(threshold)
        return await self.check_password(password, ntlm=ntlm, pad=pad) >= threshold


def _ntlm_hash(password: str) -> str:
    return _md4(password.encode("utf-16-le")).upper()
