"""Talks to kms-service (docs/DESIGN.md).

Gets the key a value needs with the caller's iam token, keeps it in memory for a few minutes, and encrypts or
decrypts locally. Keys are never written to disk or logs. Behaves like ts-kms-client's createKmsClient.
"""

import asyncio
import base64
import binascii
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import quote

import httpx2 as httpx

from .crypto import decrypt_with_key, encrypt_with_key
from .format import ALGORITHM, KEY_BYTES, Header, Owner, assert_owner, parse

type KmsErrorCode = Literal[
    "key_not_found", "key_destroying", "key_destroyed", "forbidden", "kms_unavailable", "bad_response"
]

_STATUS_CODES: dict[int, KmsErrorCode] = {
    404: "key_not_found",
    409: "key_destroying",
    410: "key_destroyed",
    401: "forbidden",
    403: "forbidden",
}


class KmsClientError(Exception):
    def __init__(self, code: KmsErrorCode, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.code: KmsErrorCode = code
        self.status = status


@dataclass(frozen=True)
class _CachedKey:
    version: int
    key: bytes
    expires_at: float


def _owner_key(owner: Owner) -> str:
    return f"{owner.type}:{owner.id}"


class KmsClient:
    """A client for kms-service. Create it with `create_kms_client`."""

    def __init__(
        self,
        *,
        base_url: str,
        get_token: Callable[[], Awaitable[str]],
        key_cache_ttl_seconds: float,
        timeout_seconds: float,
        http_client: httpx.AsyncClient | None,
        now: Callable[[], float],
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._get_token = get_token
        self._ttl = key_cache_ttl_seconds
        self._timeout = timeout_seconds
        self._http_client = http_client
        self._now = now
        # "client:<id>" -> current key; "client:<id>#<version>" -> a specific version.
        self._cache: dict[str, _CachedKey] = {}
        # One request per key at a time, however many callers ask at once.
        self._in_flight: dict[str, asyncio.Task[_CachedKey]] = {}

    async def ensure_key(self, owner: Owner, business_id: str) -> None:
        """Creates the owner's key in kms-service if it does not exist yet; asking twice is safe."""
        assert_owner(owner)
        await self._request(
            "POST",
            "/v1/keys",
            {"owner_type": owner.type, "owner_id": owner.id, "business_id": business_id},
        )

    async def encrypt(self, owner: Owner, plaintext: str) -> str:
        """Encrypts a value with the owner's current key."""
        assert_owner(owner)
        cached = await self._get_key(owner, None)
        return encrypt_with_key(cached.key, Header(owner=owner, key_version=cached.version), plaintext)

    async def decrypt(self, value: str) -> str:
        """Decrypts a value with the key version it names."""
        parsed = parse(value)
        cached = await self._get_key(parsed.owner, parsed.key_version)
        return decrypt_with_key(cached.key, parsed)

    def forget(self, owner: Owner) -> None:
        """Drops the owner's keys from memory (for example after a deletion request)."""
        prefix = _owner_key(owner)
        for cache_id in list(self._cache):
            if cache_id == prefix or cache_id.startswith(f"{prefix}#"):
                del self._cache[cache_id]

    async def _send(self, method: str, url: str, headers: dict[str, str], body: Any) -> httpx.Response:
        if self._http_client is not None:
            return await self._http_client.request(
                method, url, headers=headers, json=body, timeout=self._timeout, follow_redirects=False
            )
        async with httpx.AsyncClient(timeout=self._timeout, follow_redirects=False) as client:
            return await client.request(method, url, headers=headers, json=body)

    async def _request(self, method: str, path: str, body: Any = None) -> httpx.Response:
        try:
            token = await self._get_token()
            response = await self._send(
                method, f"{self._base_url}{path}", {"authorization": f"Bearer {token}"}, body
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            raise KmsClientError("kms_unavailable", "kms-service could not be reached") from None
        if response.is_success:
            return response
        code = _STATUS_CODES.get(response.status_code, "kms_unavailable")
        raise KmsClientError(code, f"kms-service answered {response.status_code}", response.status_code)

    async def _fetch_key(self, owner: Owner, version: int | None) -> _CachedKey:
        base = f"/v1/keys/{owner.type}/{quote(owner.id, safe='')}"
        response = await self._request("GET", base if version is None else f"{base}/versions/{version}")
        try:
            body = response.json()
        except ValueError:
            raise KmsClientError("bad_response", "kms-service sent an unreadable answer") from None
        key: bytes | None = None
        if isinstance(body, dict) and isinstance(body.get("key"), str):
            try:
                key = base64.b64decode(body["key"], validate=True)
            except binascii.Error:
                key = None
        got_version = body.get("version") if isinstance(body, dict) else None
        if (
            key is None
            or len(key) != KEY_BYTES
            or body.get("algorithm") != ALGORITHM
            or isinstance(got_version, bool)
            or not isinstance(got_version, int)
            or got_version < 1
            or (version is not None and got_version != version)
        ):
            raise KmsClientError("bad_response", "kms-service sent an unexpected key")
        return _CachedKey(version=got_version, key=key, expires_at=self._now() + self._ttl)

    async def _get_key(self, owner: Owner, version: int | None) -> _CachedKey:
        cache_id = _owner_key(owner) if version is None else f"{_owner_key(owner)}#{version}"
        cached = self._cache.get(cache_id)
        if cached is not None and cached.expires_at > self._now():
            return cached
        task = self._in_flight.get(cache_id)
        if task is None:
            task = asyncio.ensure_future(self._load(owner, version, cache_id))
            self._in_flight[cache_id] = task
            task.add_done_callback(lambda done: self._finish(cache_id, done))
        # shield: one caller giving up must not cancel the request the others are waiting for.
        return await asyncio.shield(task)

    async def _load(self, owner: Owner, version: int | None, cache_id: str) -> _CachedKey:
        fetched = await self._fetch_key(owner, version)
        self._cache[cache_id] = fetched
        # The current key is also the key for its own version.
        if version is None:
            self._cache[f"{_owner_key(owner)}#{fetched.version}"] = fetched
        return fetched

    def _finish(self, cache_id: str, task: asyncio.Task[_CachedKey]) -> None:
        if self._in_flight.get(cache_id) is task:
            del self._in_flight[cache_id]
        # Mark the outcome as seen, so a failure nobody waited for is not reported as "never retrieved".
        if not task.cancelled():
            task.exception()


def create_kms_client(
    *,
    base_url: str,
    get_token: Callable[[], Awaitable[str]],
    key_cache_ttl_seconds: float = 300.0,
    timeout_seconds: float = 5.0,
    http_client: httpx.AsyncClient | None = None,
    now: Callable[[], float] = time.monotonic,
) -> KmsClient:
    """A client for kms-service.

    `get_token` returns an iam token with audience kms-service (for example py-auth-boilerplate's token
    provider). `http_client` is optional; without it, each request to kms-service opens its own connection
    (keys are cached, so requests are rare).
    """
    return KmsClient(
        base_url=base_url,
        get_token=get_token,
        key_cache_ttl_seconds=key_cache_ttl_seconds,
        timeout_seconds=timeout_seconds,
        http_client=http_client,
        now=now,
    )
