"""Canonical JSON and hashing primitives for proof packages (PROOF_SPEC v0.1).

Canonical form: keys recursively sorted, UTF-8, no insignificant whitespace.
Hash: sha256 over canonical JSON, hex-encoded.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(obj: Any) -> str:
    """Return canonical JSON text: recursively key-sorted, stable separators."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_bytes(obj: Any) -> bytes:
    """Canonical JSON encoded as UTF-8 bytes (the signed byte string)."""
    return canonical_json(obj).encode("utf-8")


def sha256_hex(obj: Any) -> str:
    """sha256 over the canonical JSON form, hex-encoded."""
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def sha256_hex_of_bytes(data: bytes) -> str:
    """sha256 over raw bytes, hex-encoded (for executor results passed as bytes)."""
    return hashlib.sha256(data).hexdigest()


def args_hash(args: dict) -> str:
    """Hash the exact action arguments object."""
    return sha256_hex(args)


def policy_version_hash(policy: dict) -> str:
    """Hash the exact policy document that produced the decision."""
    return sha256_hex(policy)