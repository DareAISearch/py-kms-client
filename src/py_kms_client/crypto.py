"""AES-256-GCM from the `cryptography` library.

Never write encryption code anywhere else (CONVENTIONS.md §6).
"""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .format import KEY_BYTES, NONCE_BYTES, FormatError, Header, ParsedValue, build_header, parse, serialize


class DecryptError(Exception):
    def __init__(self) -> None:
        # Deliberately generic: never say why, never include the value.
        super().__init__("the value could not be decrypted")


def _assert_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_BYTES:
        raise FormatError(f"a key must be {KEY_BYTES} bytes")


def encrypt_with_key(key: bytes, header: Header, plaintext: str, nonce: bytes | None = None) -> str:
    """Encrypts with a given key.

    `nonce` is only for test vectors; normal use leaves it out and gets a fresh random nonce for every value.
    """
    _assert_key(key)
    if nonce is None:
        nonce = os.urandom(NONCE_BYTES)
    if len(nonce) != NONCE_BYTES:
        raise FormatError("invalid nonce")
    header_text = build_header(header)
    sealed = AESGCM(bytes(key)).encrypt(nonce, plaintext.encode("utf-8"), header_text.encode("utf-8"))
    return serialize(header_text, nonce, sealed)


def decrypt_with_key(key: bytes, value: ParsedValue) -> str:
    """Decrypts a parsed value with the key it names. Raises DecryptError when anything does not match."""
    _assert_key(key)
    try:
        plaintext = AESGCM(bytes(key)).decrypt(value.nonce, value.sealed, value.header.encode("utf-8"))
        return plaintext.decode("utf-8")
    except InvalidTag, UnicodeDecodeError:
        raise DecryptError() from None


def decrypt_value_with_key(key: bytes, value: str) -> str:
    """Convenience for tests and tools: parse, then decrypt."""
    return decrypt_with_key(key, parse(value))
