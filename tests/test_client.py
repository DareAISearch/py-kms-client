import asyncio
import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any

import httpx2 as httpx
import pytest

from py_kms_client import KmsClient, KmsClientError, Owner, create_kms_client

OWNER = Owner(type="client", id="0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f90")
BUSINESS = "0190a6b8-0000-7000-8000-000000000001"


@dataclass
class FakeKms:
    """A stand-in for kms-service: answers key requests and records every call."""

    versions: dict[int, bytes] = field(default_factory=lambda: {1: bytes([1]) * 32})
    current: int = 1
    status: int = 200
    delay: float = 0.0
    calls: list[dict[str, Any]] = field(default_factory=list)

    async def handle(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.calls.append(
            {
                "method": request.method,
                "url": str(request.url),
                "auth": request.headers.get("authorization"),
                "body": body,
            }
        )
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.status != 200:
            return httpx.Response(self.status, json={})
        if request.method == "POST":
            return httpx.Response(201, json={})
        match = re.search(r"/versions/(\d+)$", str(request.url))
        version = int(match.group(1)) if match else self.current
        key = self.versions.get(version)
        if key is None:
            return httpx.Response(404, json={})
        return httpx.Response(
            200,
            json={
                "owner_type": OWNER.type,
                "owner_id": OWNER.id,
                "version": version,
                "algorithm": "A256GCM",
                "key": base64.b64encode(key).decode(),
            },
        )


def make_client(fake: FakeKms, clock: list[float] | None = None) -> KmsClient:
    time = clock if clock is not None else [0.0]

    async def get_token() -> str:
        return "token-123"

    return create_kms_client(
        base_url="http://kms.test/",
        get_token=get_token,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(fake.handle)),
        now=lambda: time[0],
    )


async def test_encrypts_and_decrypts_sending_the_iam_token() -> None:
    fake = FakeKms()
    kms = make_client(fake)
    value = await kms.encrypt(OWNER, "hello")
    assert value.startswith(f"kms1.A256GCM.client.{OWNER.id}.1.")
    assert await kms.decrypt(value) == "hello"
    assert fake.calls[0]["method"] == "GET"
    assert fake.calls[0]["url"] == f"http://kms.test/v1/keys/client/{OWNER.id}"
    assert fake.calls[0]["auth"] == "Bearer token-123"


async def test_keeps_keys_in_memory_and_asks_once_for_concurrent_callers() -> None:
    fake = FakeKms(delay=0.01)
    kms = make_client(fake)
    await asyncio.gather(kms.encrypt(OWNER, "a"), kms.encrypt(OWNER, "b"), kms.encrypt(OWNER, "c"))
    value = await kms.encrypt(OWNER, "d")
    await kms.decrypt(value)
    assert len(fake.calls) == 1


async def test_one_caller_giving_up_does_not_cancel_the_others() -> None:
    fake = FakeKms(delay=0.05)
    kms = make_client(fake)
    first = asyncio.ensure_future(kms.encrypt(OWNER, "a"))
    second = asyncio.ensure_future(kms.encrypt(OWNER, "b"))
    await asyncio.sleep(0.01)
    first.cancel()
    assert (await second).startswith("kms1.")
    assert len(fake.calls) == 1


async def test_asks_again_once_the_cache_time_has_passed() -> None:
    fake = FakeKms()
    clock = [0.0]
    kms = make_client(fake, clock)
    await kms.encrypt(OWNER, "a")
    clock[0] = 300.001
    await kms.encrypt(OWNER, "b")
    assert len(fake.calls) == 2


async def test_decrypts_an_older_value_with_the_key_version_it_names() -> None:
    fake = FakeKms(versions={1: bytes([1]) * 32, 2: bytes([2]) * 32}, current=1)
    kms = make_client(fake)
    old = await kms.encrypt(OWNER, "written with version 1")
    fake.current = 2
    kms.forget(OWNER)
    fresh = await kms.encrypt(OWNER, "written with version 2")
    assert f".{OWNER.id}.2." in fresh
    assert await kms.decrypt(old) == "written with version 1"
    assert f"http://kms.test/v1/keys/client/{OWNER.id}/versions/1" in [c["url"] for c in fake.calls]


@pytest.mark.parametrize(
    ("status", "code"),
    [
        (404, "key_not_found"),
        (409, "key_destroying"),
        (410, "key_destroyed"),
        (401, "forbidden"),
        (403, "forbidden"),
        (503, "kms_unavailable"),
    ],
)
async def test_maps_kms_service_answers_to_error_codes(status: int, code: str) -> None:
    kms = make_client(FakeKms(status=status))
    with pytest.raises(KmsClientError) as caught:
        await kms.encrypt(OWNER, "x")
    assert caught.value.code == code
    assert caught.value.status == status


async def test_reports_an_unreachable_kms_service_as_kms_unavailable() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    async def get_token() -> str:
        return "t"

    kms = create_kms_client(
        base_url="http://kms.test",
        get_token=get_token,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(refuse)),
    )
    with pytest.raises(KmsClientError) as caught:
        await kms.encrypt(OWNER, "x")
    assert caught.value.code == "kms_unavailable"


@pytest.mark.parametrize(
    "answer",
    [
        {"version": 1, "algorithm": "A256GCM", "key": "c2hvcnQ="},
        {"version": 1, "algorithm": "A128GCM", "key": base64.b64encode(bytes(32)).decode()},
        {"version": True, "algorithm": "A256GCM", "key": base64.b64encode(bytes(32)).decode()},
        {"version": 1, "algorithm": "A256GCM", "key": "not base64!"},
        ["not", "an", "object"],
    ],
)
async def test_refuses_an_unexpected_key(answer: Any) -> None:
    async def get_token() -> str:
        return "t"

    kms = create_kms_client(
        base_url="http://kms.test",
        get_token=get_token,
        http_client=httpx.AsyncClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json=answer))
        ),
    )
    with pytest.raises(KmsClientError) as caught:
        await kms.encrypt(OWNER, "x")
    assert caught.value.code == "bad_response"


async def test_ensure_key_asks_kms_service_to_create_the_key() -> None:
    fake = FakeKms()
    await make_client(fake).ensure_key(OWNER, BUSINESS)
    assert fake.calls[0] == {
        "method": "POST",
        "url": "http://kms.test/v1/keys",
        "auth": "Bearer token-123",
        "body": {"owner_type": "client", "owner_id": OWNER.id, "business_id": BUSINESS},
    }


async def test_reads_a_value_written_by_ts_kms_client() -> None:
    # The first shared vector was produced with Node; py-kms-client must read it through the client too.
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    value = (
        "kms1.A256GCM.client.0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f90.1.AAECAwQFBgcICQoL."
        "F3C5drWR4mnsL_zi345YC-ykp3GIGjIMVALFxnKTduck78qFy7j5kc21p_rU"
    )
    kms = make_client(FakeKms(versions={1: key}))
    assert await kms.decrypt(value) == "Prompt ranking for Example Co"
