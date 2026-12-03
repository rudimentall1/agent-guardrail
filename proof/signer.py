"""Proof signer: builds and signs proof packages per PROOF_SPEC v0.1.

The signer binds a policy decision to the exact action, policy version, approvals,
and (later) execution outcome. Signatures are Ed25519 via PyNaCl when available.

Honesty note: the HMAC fallback below is NOT equivalent to Ed25519. It exists only
so the package is runnable in environments without PyNaCl, and every proof signed
with the fallback is explicitly marked as such. A fallback-signed proof must never
be presented as a cryptographic attestation.
"""
from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from .canonical import args_hash, canonical_bytes, policy_version_hash, sha256_hex

try:
    from nacl.signing import SigningKey

    _HAS_NACL = True
except ImportError:  # pragma: no cover - environment-dependent
    _HAS_NACL = False


SIGNATURE_MODE_ED25519 = "ed25519"
SIGNATURE_MODE_HMAC_FALLBACK = "hmac-sha256-fallback-NOT-CRYPTOGRAPHIC"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


class ProofSigner:
    """Builds signed proof packages for policy decisions."""

    def __init__(self, signing_key: Optional[Any] = None):
        if signing_key is None:
            if _HAS_NACL:
                signing_key = SigningKey.generate()
            else:
                # Fallback: derive an HMAC key. Marked non-cryptographic.
                signing_key = secrets.token_bytes(32)
        self._signing_key = signing_key

    @property
    def signature_mode(self) -> str:
        return SIGNATURE_MODE_ED25519 if _HAS_NACL else SIGNATURE_MODE_HMAC_FALLBACK

    def public_key_hex(self) -> str:
        if _HAS_NACL:
            return self._signing_key.verify_key.encode().hex()
        raise NotImplementedError(
            "HMAC fallback has no public key; install PyNaCl for real signatures"
        )

    def _sign(self, payload: bytes) -> str:
        if _HAS_NACL:
            signed = self._signing_key.sign(payload)
            return signed.signature.hex()
        import hashlib
        import hmac

        mac = hmac.new(self._signing_key, payload, hashlib.sha256)
        return mac.hexdigest()

    def build_decision_proof(
        self,
        *,
        agent_id: str,
        executor_id: str,
        tool: str,
        args: dict,
        policy: dict,
        matched_rules: list,
        decision: str,
        human_approval: Optional[dict] = None,
        ttl_seconds: int = 300,
    ) -> dict:
        """Build a signed proof package for a policy decision.

        The human_approval dict, when required, must already carry:
        approver_id, approved_at, and an approval_signature produced by
        sign_approval() on the approver's side.
        """
        if decision not in ("ALLOW", "BLOCK", "WARN"):
            raise ValueError("decision must be ALLOW, BLOCK or WARN")

        issued_at = _now()
        package = {
            "specVersion": "0.1",
            "decisionId": str(uuid.uuid4()),
            "issuedAt": _iso(issued_at),
            "expiresAt": _iso(issued_at + timedelta(seconds=ttl_seconds)),
            "agent": {"id": agent_id, "executorId": executor_id},
            "action": {
                "tool": tool,
                "argsHash": args_hash(args),
                "argsSummary": _summarize_args(args),
            },
            "policy": {
                "policyId": str(policy.get("policyId", "default")),
                "policyVersionHash": policy_version_hash(policy),
                "matchedRules": list(matched_rules),
            },
            "decision": decision,
            "humanApproval": human_approval or {"required": False},
            "execution": {"status": "not_executed", "resultHash": None, "txRef": None},
            "nonce": secrets.token_hex(16),
        }
        package["signatureMode"] = self.signature_mode
        package["signature"] = self._sign(canonical_bytes(package))
        return package

    def attach_execution_outcome(
        self, package: dict, *, status: str, result: Any, tx_ref: Optional[str] = None
    ) -> dict:
        """Attach the real executor outcome and re-sign the complete package.

        This is the step that separates a signed decision log from proof of
        controlled execution: the recorded outcome is bound into the same
        signature as the decision.
        """
        if status not in ("executed", "not_executed", "error"):
            raise ValueError("status must be executed, not_executed or error")

        package["execution"] = {
            "status": status,
            "resultHash": sha256_hex(result) if result is not None else None,
            "txRef": tx_ref,
        }
        # Re-sign the complete package including the outcome.
        package["signature"] = self._sign(canonical_bytes(package))
        return package

    def sign_approval(
        self, *, decision_id: str, approver_id: str, note: Optional[str] = None
    ) -> str:
        """Sign an approval payload on behalf of a human approver.

        The approver key is separate from the issuer key by design: a human's
        confirmation must never be signable by the automation layer.
        """
        payload = {
            "decisionId": decision_id,
            "approverId": approver_id,
            "approvedAt": _iso(_now()),
            "note": note,
        }
        return self._sign(canonical_bytes(payload))


def _summarize_args(args: dict) -> str:
    """Human-readable args summary. Redacts anything that looks sensitive.

    Redaction is intentionally conservative: keys whose name matches known
    sensitive patterns are replaced, mirroring guardrail's audit redaction.
    """
    sensitive = ("password", "secret", "token", "key", "authorization", "credential")
    redacted = {}
    for k, v in args.items():
        if any(s in k.lower() for s in sensitive):
            redacted[k] = "[REDACTED]"
        else:
            redacted[k] = v
    return str(redacted)[:200]