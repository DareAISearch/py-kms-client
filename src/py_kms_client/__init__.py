"""py-kms-client: encrypt and decrypt client and personal data with keys from kms-service.

Design: docs/DESIGN.md. Same stored format and test vectors as ts-kms-client.
"""

from .client import KmsClient, KmsClientError, KmsErrorCode, create_kms_client
from .crypto import DecryptError, decrypt_value_with_key, decrypt_with_key, encrypt_with_key
from .format import (
    ALGORITHM,
    FORMAT_VERSION,
    KEY_BYTES,
    NONCE_BYTES,
    TAG_BYTES,
    FormatError,
    Header,
    Owner,
    OwnerType,
    ParsedValue,
    build_header,
    parse,
)

__version__ = "0.1.0"

__all__ = [
    "ALGORITHM",
    "FORMAT_VERSION",
    "KEY_BYTES",
    "NONCE_BYTES",
    "TAG_BYTES",
    "DecryptError",
    "FormatError",
    "Header",
    "KmsClient",
    "KmsClientError",
    "KmsErrorCode",
    "Owner",
    "OwnerType",
    "ParsedValue",
    "__version__",
    "build_header",
    "create_kms_client",
    "decrypt_value_with_key",
    "decrypt_with_key",
    "encrypt_with_key",
    "parse",
]
