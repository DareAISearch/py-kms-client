"""The stored format of an encrypted value (docs/DESIGN.md). One self-describing string:

    kms1.A256GCM.<owner type>.<owner id>.<key version>.<nonce>.<ciphertext + tag>

The first five parts are the header. The header is also the AES-GCM additional authenticated data, so a value
can never be moved to another owner, key version or algorithm without failing to decrypt. Recording the
algorithm and key version keeps the format crypto-agile (platform decision D59).

Identical to ts-kms-client's src/format.ts; both are checked against the same shared test vectors.
"""

import base64
import re
from dataclasses import dataclass
from typing import Literal

FORMAT_VERSION = "kms1"
ALGORITHM = "A256GCM"
NONCE_BYTES = 12
TAG_BYTES = 16
KEY_BYTES = 32

type OwnerType = Literal["client", "person"]

_OWNER_TYPES: dict[str, OwnerType] = {"client": "client", "person": "person"}
_OWNER_ID = re.compile(r"[A-Za-z0-9-]{1,64}")
_KEY_VERSION = re.compile(r"[1-9][0-9]{0,8}")
_BASE64URL = re.compile(r"[A-Za-z0-9_-]*")


class FormatError(ValueError):
    """A value, key, nonce or owner that does not follow the stored format."""


@dataclass(frozen=True)
class Owner:
    type: OwnerType
    id: str


@dataclass(frozen=True)
class Header:
    owner: Owner
    key_version: int


@dataclass(frozen=True)
class ParsedValue:
    owner: Owner
    key_version: int
    header: str
    nonce: bytes
    sealed: bytes


def assert_owner(owner: Owner) -> None:
    if owner.type not in ("client", "person"):
        raise FormatError('owner type must be "client" or "person"')
    if not isinstance(owner.id, str) or not _OWNER_ID.fullmatch(owner.id):
        raise FormatError("owner id must be 1-64 letters, digits or dashes")


def build_header(header: Header) -> str:
    assert_owner(header.owner)
    version = header.key_version
    if isinstance(version, bool) or not isinstance(version, int) or not 1 <= version <= 2**53 - 1:
        raise FormatError("key version must be a positive integer")
    return ".".join([FORMAT_VERSION, ALGORITHM, header.owner.type, header.owner.id, str(version)])


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    if not _BASE64URL.fullmatch(text) or len(text) % 4 == 1:
        raise FormatError("invalid base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def serialize(header: str, nonce: bytes, sealed: bytes) -> str:
    return f"{header}.{b64url_encode(nonce)}.{b64url_encode(sealed)}"


def parse(value: str) -> ParsedValue:
    parts = value.split(".") if isinstance(value, str) else []
    if len(parts) != 7:
        raise FormatError("not an encrypted value")
    fmt, algorithm, owner_type, owner_id, version, nonce_text, sealed_text = parts
    if fmt != FORMAT_VERSION:
        raise FormatError(f'unknown format "{fmt}"')
    if algorithm != ALGORITHM:
        raise FormatError(f'unsupported algorithm "{algorithm}"')
    if not _KEY_VERSION.fullmatch(version):
        raise FormatError("invalid key version")
    checked_type = _OWNER_TYPES.get(owner_type)
    if checked_type is None:
        raise FormatError('owner type must be "client" or "person"')
    owner = Owner(type=checked_type, id=owner_id)
    assert_owner(owner)
    nonce = b64url_decode(nonce_text)
    sealed = b64url_decode(sealed_text)
    if len(nonce) != NONCE_BYTES:
        raise FormatError("invalid nonce")
    if len(sealed) < TAG_BYTES:
        raise FormatError("invalid ciphertext")
    return ParsedValue(
        owner=owner,
        key_version=int(version),
        header=".".join([fmt, algorithm, owner_type, owner_id, version]),
        nonce=nonce,
        sealed=sealed,
    )
