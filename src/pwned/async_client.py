from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from typing import Any
from urllib.parse import quote

import httpx
from pydantic import TypeAdapter, ValidationError

from pwned.cache import ResponseCache, _service_cache_key
from pwned.client import (
    BASE_URL,
    MAX_RETRIES,
    REQUEST_TIMEOUT,
    HIBPError,
    NotFoundError,
    RateLimitError,
    _account_range_adapter,
    _breaches_adapter,
    _build_account_breaches_params,
    _build_breaches_params,
    _build_headers,
    _cache_key,
    _compute_retry_delay,
    _data_class_descriptions_adapter,
    _describe_request_error,
    _hash_email,
    _is_email,
    _match_range_suffix,
    _parse_raw_retry_after,
    _pastes_adapter,
    _raise_for_error_response,
    _str_list_adapter,
    _str_list_dict_adapter,
    _subscribed_domains_adapter,
    _validate_range_prefix,
    _validate_retry_jitter,
)
from pwned.config import DEFAULT_USER_AGENT, _clean_api_key
from pwned.models import (
    Breach,
    BreachedAccountRangeResult,
    DataClassDescription,
    DnsToken,
    EmailAlias,
    MetaTag,
    Paste,
    SearchResult,
    SubscribedDomain,
    Subscription,
)


async def _empty_if_not_found[T](coro: Awaitable[list[T]]) -> list[T]:
    """Await a list-returning request, converting 404 NotFoundError to an empty list."""
    try:
        return await coro
    except NotFoundError:
        return []


class AsyncHIBPClient:
    """Asynchronous client for the Have I Been Pwned v3 API."""

    def __init__(
        self,
        api_key: str | None = None,
        user_agent: str = DEFAULT_USER_AGENT,
        *,
        base_url: str = BASE_URL,
        timeout: float = REQUEST_TIMEOUT,
        max_retries: int = MAX_RETRIES,
        retry_jitter: float = 0.0,
        proxy: str | None = None,
        client: httpx.AsyncClient | None = None,
        cache: ResponseCache | None = None,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be non-negative")
        self._max_retries = max_retries
        self._retry_jitter = _validate_retry_jitter(retry_jitter)
        self._cache = cache
        api_key = _clean_api_key(api_key)
        self._injected_api_key = api_key if client is not None else None
        if client is not None:
            self._client = client
            self._owns_client = False
        else:
            self._client = httpx.AsyncClient(
                base_url=base_url,
                headers=_build_headers(api_key, user_agent),
                timeout=timeout,
                proxy=proxy,
            )
            self._owns_client = True

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> AsyncHIBPClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        if self._injected_api_key:
            kwargs["headers"] = {"hibp-api-key": self._injected_api_key}
        for attempt in range(self._max_retries + 1):
            try:
                resp = await self._client.request(method, path, **kwargs)
            except httpx.RequestError as exc:
                detail, cause = _describe_request_error(exc)
                raise HIBPError(f"Request failed: {detail}") from cause
            if resp.status_code == 429:
                if attempt == self._max_retries:
                    raise RateLimitError(
                        "Rate limit exceeded after retries",
                        retry_after=_parse_raw_retry_after(resp),
                    )
                await asyncio.sleep(_compute_retry_delay(resp, jitter=self._retry_jitter))
                continue
            _raise_for_error_response(resp)
            return resp
        # Unreachable: 429 on final attempt raises, all other status codes return or raise.
        raise RateLimitError("Rate limit exceeded after retries")  # pragma: no cover

    async def _get_cached_or_fetch[T](
        self, path: str, adapter: TypeAdapter[T], params: dict[str, str] | None = None
    ) -> T:
        if self._cache is not None:
            key = _service_cache_key(_cache_key(path, params), self._client.base_url, BASE_URL)
            cached = self._cache.get(key)
            if cached is not None:
                try:
                    return adapter.validate_json(cached)
                except ValidationError:
                    pass  # Refetch invalid entries written by earlier versions.
        resp = await self._request("GET", path, params=params or {})
        result = adapter.validate_json(resp.content)
        if self._cache is not None:
            self._cache.set(key, resp.content)
        return result

    async def get_breaches(
        self,
        *,
        domain: str | None = None,
        is_spam_list: bool | None = None,
        include_unverified: bool = True,
    ) -> list[Breach]:
        params = _build_breaches_params(domain, is_spam_list, include_unverified)
        return await self._get_cached_or_fetch("/breaches", _breaches_adapter, params=params)

    async def get_breach(self, name: str) -> Breach:
        resp = await self._request("GET", f"/breach/{quote(name, safe='')}")
        return Breach.model_validate_json(resp.content)

    async def get_latest_breach(self) -> Breach:
        resp = await self._request("GET", "/latestbreach")
        return Breach.model_validate_json(resp.content)

    async def get_data_classes(self) -> list[str]:
        return await self._get_cached_or_fetch("/dataclasses", _str_list_adapter)

    async def get_data_class_descriptions(self) -> list[DataClassDescription]:
        return await self._get_cached_or_fetch(
            "/dataclasses/descriptions", _data_class_descriptions_adapter
        )

    async def get_account_breaches(
        self,
        account: str,
        *,
        truncate: bool = True,
        domain: str | None = None,
        include_unverified: bool = True,
    ) -> list[Breach]:
        resp = await self._request(
            "GET",
            f"/breachedaccount/{quote(account, safe='')}",
            params=_build_account_breaches_params(truncate, domain, include_unverified),
        )
        return _breaches_adapter.validate_json(resp.content)

    async def get_account_range(self, prefix: str) -> list[BreachedAccountRangeResult]:
        validated_prefix = _validate_range_prefix(prefix)
        resp = await self._request("GET", f"/breachedaccount/range/{validated_prefix}")
        return _account_range_adapter.validate_json(resp.content)

    async def check_account_range(self, email: str) -> list[str]:
        prefix, suffix = _hash_email(email)
        try:
            results = await self.get_account_range(prefix)
        except NotFoundError:
            return []
        return _match_range_suffix(results, suffix)

    async def get_domain_breaches(self, domain: str) -> dict[str, list[str]]:
        resp = await self._request("GET", f"/breacheddomain/{quote(domain, safe='')}")
        return _str_list_dict_adapter.validate_json(resp.content)

    async def get_subscribed_domains(self) -> list[SubscribedDomain]:
        resp = await self._request("GET", "/subscribeddomains")
        return _subscribed_domains_adapter.validate_json(resp.content)

    async def remove_subscribed_domain(self, domain: str) -> None:
        await self._request("DELETE", f"/subscribeddomains/{quote(domain, safe='')}")

    async def generate_dns_token(self, domain: str) -> DnsToken:
        resp = await self._request(
            "POST",
            "/domainVerification/generateDnsToken",
            json={"DomainName": domain},
        )
        return DnsToken.model_validate_json(resp.content)

    async def verify_dns_token(self, domain: str) -> None:
        await self._request(
            "POST",
            "/domainVerification/verifyDnsToken",
            json={"DomainName": domain},
        )

    async def send_verification_email(self, domain: str, email_alias: EmailAlias) -> None:
        await self._request(
            "POST",
            "/domainVerification/sendEmail",
            json={"DomainName": domain, "EmailAlias": email_alias},
        )

    async def generate_meta_tag(self, domain: str) -> MetaTag:
        resp = await self._request(
            "POST",
            "/domainVerification/generateMetaTag",
            json={"DomainName": domain},
        )
        return MetaTag.model_validate_json(resp.content)

    async def verify_meta_tag(self, domain: str) -> None:
        await self._request(
            "POST",
            "/domainVerification/verifyMetaTag",
            json={"DomainName": domain},
        )

    async def get_pastes(self, email: str) -> list[Paste]:
        resp = await self._request("GET", f"/pasteaccount/{quote(email, safe='')}")
        return _pastes_adapter.validate_json(resp.content)

    async def get_stealer_logs_by_email(self, email: str) -> list[str]:
        resp = await self._request("GET", f"/stealerlogsbyemail/{quote(email, safe='')}")
        return _str_list_adapter.validate_json(resp.content)

    async def get_stealer_logs_by_website_domain(self, domain: str) -> list[str]:
        resp = await self._request("GET", f"/stealerlogsbywebsitedomain/{quote(domain, safe='')}")
        return _str_list_adapter.validate_json(resp.content)

    async def get_stealer_logs_by_email_domain(self, domain: str) -> dict[str, list[str]]:
        resp = await self._request("GET", f"/stealerlogsbyemaildomain/{quote(domain, safe='')}")
        return _str_list_dict_adapter.validate_json(resp.content)

    async def get_subscription_status(self) -> Subscription:
        resp = await self._request("GET", "/subscription/status")
        return Subscription.model_validate_json(resp.content)

    async def search_account(
        self,
        account: str,
        *,
        truncate: bool = True,
        domain: str | None = None,
        include_unverified: bool = True,
        include_stealer_logs: bool = False,
    ) -> SearchResult:
        breaches_coro = _empty_if_not_found(
            self.get_account_breaches(
                account,
                truncate=truncate,
                domain=domain,
                include_unverified=include_unverified,
            )
        )
        if not _is_email(account):
            breaches = await breaches_coro
            return SearchResult(breaches=breaches, pastes=[], stealer_logs=None)

        breaches_task = asyncio.create_task(breaches_coro)
        pastes_task = asyncio.create_task(_empty_if_not_found(self.get_pastes(account)))
        tasks: list[asyncio.Task[Any]] = [breaches_task, pastes_task]
        logs_task = None
        if include_stealer_logs:
            logs_task = asyncio.create_task(
                _empty_if_not_found(self.get_stealer_logs_by_email(account))
            )
            tasks.append(logs_task)
        try:
            await asyncio.gather(*tasks)
        except BaseException:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise
        return SearchResult(
            breaches=breaches_task.result(),
            pastes=pastes_task.result(),
            stealer_logs=logs_task.result() if logs_task is not None else None,
        )
