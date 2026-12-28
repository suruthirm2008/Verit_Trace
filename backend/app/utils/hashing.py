"""SHA-256 hashing helpers for evidence integrity verification.

Note: SHA-256 is a cryptographic hash used for integrity checking only.
It does NOT encrypt, hide, or sign evidence contents.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

HASH_CHUNK_SIZE = 65536  # 64 KiB


def compute_sha256_bytes(data: bytes) -> str:
    """Calculate lowercase hexadecimal SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(file_path: Path) -> str:
    """Calculate lowercase hexadecimal SHA-256 digest by streaming file bytes."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(HASH_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()
