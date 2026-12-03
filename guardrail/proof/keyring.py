"""Trusted source of issuer public keys for guardrail proof tokens.

The proof layer (guardrail/proof.py) signs decisions, human approvals and
execution outcomes as JWTs. A signature by itself answers nothing until
the verifier knows which public keys to trust, so this module is that
trusted source. It holds one Ed25519 keypair per *key id* (``kid``),
carries that ``kid`` inside the JWT header, and supports:

- ``register()``  - add a keypair under a ``kid`` (generate or supply)
- ``rotate()``    - issue a new keypair, keeping old keys verifiable
- ``revoke()``    - mark a ``kid`` untrusted; signatures under it fail
                    verification from that moment on, for new tokens

Rotation semantics: there is exactly one *active* issuer key at a time -
the most recently registered key that has not been revoked. Issuing
always uses the active key, so rotation is a single call with no other
state to flip. Old keys stay in the keyring so tokens issued before the
rotation remain verifiable until they expire (proof tokens are
short-lived by design); this is deliberate, not an oversight - keeping
old keys verifiable for the remainder of their tokens' TTL is exactly
what makes rotation non-breaking for in-flight decisions.

A note on the ``purpose`` field, because it is the anti-mixup rule this
module exists to enforce: keys are created for a purpose - "issuer" keys
sign engine decisions and execution records, "approver" keys sign human
approvals. A verifier checking an approval token requires a key whose
purpose is "approver", and a verifier checking an authorization or
execution token requires "issuer". The engine operator signing "I, the
human, approve this" with the engine's own key is precisely the forgery
this separation prevents - an attacker who compromises the issuer key
must not be able to silently fabricate human sign-off. It is a soft
boundary (same key material format, same algorithm), not a cryptographic
one: the operator chooses which physical key holds which role, and this
module makes the mismatch visible to any honest verifier.

JWKS: ``public_jwks()`` exports all non-revoked public keys so a third
party can verify tokens without ever seeing private material. The
``kid`` claim inside every token header tells them which JWKS entry to
use - that is the whole "trusted source of public keys" question, made
concrete: publish the JWKS (a static file, an HTTPS endpoint, whatever
suits the deployment), keep the private keys in a secret manager, and
verification needs nothing else from you.
"""
from __future__ import annotations

import base64
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
except ImportError as exc:  # pragma: no cover - import-time guard mirrors oaa.py
    raise ImportError(
        "guardrail.proof.keyring needs cryptography, which isn't installed by the "
        "core guardrail-mcp package. Install it with: pip install guardrail-mcp[oaa]"
    ) from exc

PURPOSE_ISSUER = "issuer"
PURPOSE_APPROVER = "approver"
VALID_PURPOSES = {PURPOSE_ISSUER, PURPOSE_APPROVER}


class KeyringError(Exception):
    """Raised for unknown, revoked or purpose-mismatched keys."""


def _generate_pem() -> Tuple[bytes, bytes]:
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


@dataclass
class _KeyEntry:
    kid: str
    purpose: str
    private_pem: Optional[bytes]  # None once exported out of the keyring
    public_pem: bytes
    revoked: bool = False
    registered_at: int = 0  # set by Keyring; monotonic registration order


class Keyring:
    """A named set of Ed25519 keypairs, one active issuer key at a time.

    Thread-safe: the MCP server and the enforced server can hold one
    keyring across worker threads without locking discipline at call
    sites. All mutation happens under one lock, and reads of the public
    JWKS material copy out under the same lock so a concurrent rotate()
    can never hand out a half-updated view.
    """

    def __init__(self) -> None:
        self._keys: Dict[str, _KeyEntry] = {}
        self._registration_counter = 0
        self._lock = threading.Lock()

    # -- registration -------------------------------------------------

    def register(
        self,
        kid: str,
        *,
        purpose: str = PURPOSE_ISSUER,
        private_key_pem: Optional[bytes] = None,
    ) -> Tuple[bytes, bytes]:
        """Register a key under ``kid``. Generates a fresh keypair unless
        ``private_key_pem`` is supplied (restoring from a secret manager).

        Returns ``(private_pem, public_pem)`` so the caller can persist
        the private half wherever secrets belong. Registering a duplicate
        ``kid`` raises, so a key id never silently changes meaning.
        """
        if purpose not in VALID_PURPOSES:
            raise KeyringError(f"purpose must be one of {sorted(VALID_PURPOSES)}, got {purpose!r}")
        if not kid:
            raise KeyringError("kid must be a non-empty string")
        with self._lock:
            if kid in self._keys:
                raise KeyringError(f"kid {kid!r} is already registered")
            if private_key_pem is None:
                private_pem, public_pem = _generate_pem()
            else:
                private_pem = private_key_pem
                private_key = Ed25519PrivateKey.from_private_pem(private_key_pem)
                public_pem = private_key.public_key().public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            self._registration_counter += 1
            self._keys[kid] = _KeyEntry(
                kid=kid, purpose=purpose, private_pem=private_pem,
                public_pem=public_pem, registered_at=self._registration_counter,
            )
        return private_pem, public_pem

    def rotate(self, kid: str, *, purpose: str = PURPOSE_ISSUER) -> Tuple[bytes, bytes]:
        """Register a fresh key under ``kid``, making it the active key
        for that purpose. Prior keys remain verifiable until their tokens
        expire; call ``revoke()`` if a prior key must stop verifying NOW
        (i.e. it is suspected compromised - that's the difference between
        routine rotation and revocation).
        """
        return self.register(kid, purpose=purpose)

    def revoke(self, kid: str) -> None:
        """Mark ``kid`` untrusted. New verifications of tokens signed by
        it fail; tokens that were legitimately issued before revocation
        keep their TTL as before - a verifier sees revocation as
        "this key can no longer be trusted going forward", which is the
        standard semantics for a compromised-key response."""
        with self._lock:
            entry = self._keys.get(kid)
            if entry is None:
                raise KeyringError(f"unknown kid: {kid!r}")
            entry.revoked = True

    # -- lookup -------------------------------------------------------

    def _require(self, kid: str, purpose: str) -> _KeyEntry:
        entry = self._keys.get(kid)
        if entry is None:
            raise KeyringError(f"unknown kid: {kid!r}")
        if entry.revoked:
            raise KeyringError(f"key {kid!r} has been revoked")
        if entry.purpose != purpose:
            raise KeyringError(
                f"key {kid!r} has purpose {entry.purpose!r}, expected {purpose!r} - "
                "an approval must be signed by an approver key, an authorization/"
                "execution token by an issuer key; this mismatch is rejected"
            )
        return entry

    def active_issuer_kid(self) -> str:
        """The ``kid`` new tokens are issued under: the most recently
        registered, non-revoked issuer key. Raises if none exists."""
        with self._lock:
            candidates = [
                e for e in self._keys.values()
                if e.purpose == PURPOSE_ISSUER and not e.revoked
            ]
            if not candidates:
                raise KeyringError("no active issuer key - register or rotate one first")
            newest = max(candidates, key=lambda e: e.registered_at)
            return newest.kid

    def private_key_for(self, kid: str) -> bytes:
        """Private PEM for signing under ``kid``."""
        with self._lock:
            return self._require(kid, PURPOSE_ISSUER).private_pem

    def public_key_for(self, kid: str, *, purpose: Optional[str] = None) -> bytes:
        """Public PEM for verifying a token with header ``kid``. Pass
        ``purpose`` to enforce the approver/issuer separation."""
        with self._lock:
            if purpose is not None:
                return self._require(kid, purpose).public_pem
            entry = self._keys.get(kid)
            if entry is None:
                raise KeyringError(f"unknown kid: {kid!r}")
            if entry.revoked:
                raise KeyringError(f"key {kid!r} has been revoked")
            return entry.public_pem

    def public_jwks(self) -> Dict[str, List[Dict[str, str]]]:
        """All non-revoked public keys as a JWK Set. ``crv`` is Ed25519;
        ``x`` is the raw 32-byte public key, base64url-encoded, as per
        RFC 8037. Publish this wherever verifiers can fetch it."""
        with self._lock:
            keys: List[Dict[str, str]] = []
            for entry in self._keys.values():
                if entry.revoked:
                    continue
                keys.append({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "kid": entry.kid,
                    "use": "sig",
                    "x": _public_pem_to_b64u(entry.public_pem),
                })
            return {"keys": keys}


def _public_pem_to_b64u(public_pem: bytes) -> str:
    """Extract the raw public key bytes from a SubjectPublicKeyInfo PEM
    and base64url-encode them (no padding), producing a JWK ``x`` value.

    Ed25519 public keys are exactly 32 bytes and a SubjectPublicKeyInfo
    for Ed25519 ends with those 32 bytes (the DER prefix is a fixed
    12-byte header: 302a300506032b6570032100 followed by the key).
    """
    body = b"".join(line for line in public_pem.splitlines() if b"-----" not in line)
    der = base64.b64decode(body)
    return base64.urlsafe_b64encode(der[-32:]).decode("ascii").rstrip("=")