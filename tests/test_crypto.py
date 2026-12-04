import json
from pathlib import Path
from typing import Any

import pytest

from py_kms_client import (
    DecryptError,
    FormatError,
    Header,
    Owner,
    decrypt_value_with_key,
    encrypt_with_key,
    parse,
)
from py_kms_client.format import b64url_decode, b64url_encode

# The same file as ts-kms-client's test/fixtures/vectors.json. Computed independently of both libraries;
# never regenerate it with a library.
VECTORS: list[dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "vectors.json").read_text(encoding="utf-8")
)["vectors"]

KEY = bytes([7]) * 32
OWNER = Owner(type="client", id="0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f90")


@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_encrypts_exactly_as_the_shared_vector_says(v: dict[str, Any]) -> None:
    result = encrypt_with_key(
        bytes.fromhex(v["key_hex"]),
        Header(owner=Owner(type=v["owner_type"], id=v["owner_id"]), key_version=v["key_version"]),
        v["plaintext"],
        bytes.fromhex(v["nonce_hex"]),
    )
    assert result == v["expected"]


@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_decrypts_the_shared_vector(v: dict[str, Any]) -> None:
    assert decrypt_value_with_key(bytes.fromhex(v["key_hex"]), v["expected"]) == v["plaintext"]


def test_round_trips_with_a_fresh_nonce_every_time() -> None:
    a = encrypt_with_key(KEY, Header(owner=OWNER, key_version=1), "hello")
    b = encrypt_with_key(KEY, Header(owner=OWNER, key_version=1), "hello")
    assert a != b
    assert decrypt_value_with_key(KEY, a) == "hello"


def test_records_the_owner_key_version_and_algorithm() -> None:
    value = encrypt_with_key(KEY, Header(owner=OWNER, key_version=4), "x")
    parsed = parse(value)
    assert parsed.owner == OWNER
    assert parsed.key_version == 4
    assert value.startswith(f"kms1.A256GCM.client.{OWNER.id}.4.")


def test_refuses_a_value_moved_to_another_owner() -> None:
    value = encrypt_with_key(KEY, Header(owner=OWNER, key_version=1), "secret")
    moved = value.replace(OWNER.id, "0190a6b8-7c2d-7e11-8f3a-4b5c6d7e8f99")
    with pytest.raises(DecryptError):
        decrypt_value_with_key(KEY, moved)


def test_refuses_a_value_moved_to_another_key_version() -> None:
    value = encrypt_with_key(KEY, Header(owner=OWNER, key_version=1), "secret")
    with pytest.raises(DecryptError):
        decrypt_value_with_key(KEY, value.replace(f"{OWNER.id}.1.", f"{OWNER.id}.2."))


def test_refuses_tampering_and_the_wrong_key_without_saying_why() -> None:
    value = encrypt_with_key(KEY, Header(owner=OWNER, key_version=1), "secret")
    parts = value.split(".")
    body = bytearray(b64url_decode(parts[6]))
    body[0] ^= 1
    parts[6] = b64url_encode(bytes(body))
    with pytest.raises(DecryptError):
        decrypt_value_with_key(KEY, ".".join(parts))
    with pytest.raises(DecryptError, match="^the value could not be decrypted$"):
        decrypt_value_with_key(bytes([8]) * 32, value)


def test_rejects_malformed_values_keys_and_owners() -> None:
    with pytest.raises(FormatError):
        parse("not-a-value")
    with pytest.raises(FormatError, match="unknown format"):
        parse("kms9.A256GCM.client.abc.1.AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA")
    with pytest.raises(FormatError, match="unsupported algorithm"):
        parse("kms1.A128GCM.client.abc.1.AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA")
    with pytest.raises(FormatError, match="invalid key version"):
        parse("kms1.A256GCM.client.abc.01.AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA")
    with pytest.raises(FormatError):
        parse("kms1.A256GCM.team.abc.1.AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA")
    with pytest.raises(FormatError, match="invalid base64url"):
        parse("kms1.A256GCM.client.abc.1.AAAA+AAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA")
    with pytest.raises(FormatError, match="invalid nonce"):
        parse("kms1.A256GCM.client.abc.1.AAAA.AAAAAAAAAAAAAAAAAAAAAA")
    with pytest.raises(FormatError):
        encrypt_with_key(bytes(16), Header(owner=OWNER, key_version=1), "x")
    with pytest.raises(FormatError):
        encrypt_with_key(KEY, Header(owner=Owner(type="client", id="has.dot"), key_version=1), "x")
    with pytest.raises(FormatError):
        encrypt_with_key(KEY, Header(owner=OWNER, key_version=0), "x")
    with pytest.raises(FormatError):
        encrypt_with_key(KEY, Header(owner=Owner(type="client", id="abc\n"), key_version=1), "x")
