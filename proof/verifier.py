"""Independent verifier for proof packages (PROOF_SPEC v0.1).

Checks, in order:
1. issuer signature over canonical bytes
2. action binding (argsHash matches presented args)
3. policy binding (policyVersionHash matches presented policy)
4. freshness (issuedAt/expiresAt window)
5. replay (nonce single-use; replays recorded, not ignored)
6. approval binding (required approvals signed and bound to decisionId)
7. outcome (execution.status matches provided executor outcome)

Fail closed: any missing field is a verification failure, not a warning.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from .canonical import args_hash, canonical_bytes, policy_version_hash, sha256_hex

try:
    from nacl.signing import VerifyKey

    _HAS_NACL = True
except ImportError:  # pragma: no cover - environment-dependent
    _HAS_NACL = False


class VerificationFailure(Exception):
    """Raised with a human-readable reason when a check fails."""


class ProofVerifier:
    """Verifies proof packages against presented evidence, fail closed."""

    def __init__(self):
        self._seen_nonces: set = set()

    def verify(
        self,
        package: dict,
        *,
        issuer_public_key_hex: Optional[str] = None,
        presented_args: Optional[dict] = None,
        presented_policy: Optional[dict] = None,
        approver_public_key_hex: Optional[str] = None,
        executor_outcome: Optional[Any] = None,
    ) -> dict:
        """Verify a proof package and return a verification report dict.

        Every input is provided by the verifier side (not taken from the package).
        Returns {"verified": bool, "checks": [...]}, raising nothing on policy
        mismatch paths so callers can log the full failure reason.
        """
        checks = []

        def record(name: str, ok: bool, detail: str = "") -> bool:
            checks.append({"check": name, "ok": ok, "detail": detail})
            return ok

        try:
            self._check_required_fields(package)
            record("structure", True, "required fields present")
        except VerificationFailure as e:
            record("structure", False, str(e))
            return {"verified": False, "checks": checks}

        # 1. issuer signature
        sig = package.get("signature")
        mode = package.get("signatureMode", "ed25519")
        body = {k: v for k, v in package.items() if k != "signature"}
        if mode == "ed25519" and issuer_public_key_hex and _HAS_NACL:
            ok = self._verify_ed25519(body, sig, issuer_public_key_hex)
            record("issuer_signature", ok, "ed25519" if ok else "signature mismatch")
        elif mode == "hmac-sha256-fallback-NOT-CRYPTOGRAPHIC":
            record(
                "issuer_signature",
                False,
                "HMAC fallback proofs are never verifiable attestations",
            )
        else:
            record("issuer_signature", False, "cannot verify signature in this environment")

        # 2. action binding
        if presented_args is not None:
            ok = package["action"]["argsHash"] == args_hash(presented_args)
            record("action_binding", ok, "argsHash mismatch" if not ok else "")
        else:
            record("action_binding", False, "presented args not provided")

        # 3. policy binding
        if presented_policy is not None:
            ok = package["policy"]["policyVersionHash"] == policy_version_hash(presented_policy)
            record("policy_binding", ok, "policyVersionHash mismatch" if not ok else "")
        else:
            record("policy_binding", False, "presented policy not provided")

        # 4. freshness
        now = datetime.now(timezone.utc)
        try:
            issued = _parse_iso(package["issuedAt"])
            expires = _parse_iso(package["expiresAt"])
            ok = issued <= now <= expires
            record("freshness", ok, "outside validity window" if not ok else "")
        except (KeyError, ValueError):
            record("freshness", False, "unparseable timestamps")

        # 5. replay
        nonce = package.get("nonce")
        if nonce in self._seen_nonces:
            record("replay", False, "nonce already seen; replay recorded")
        else:
            self._seen_nonces.add(nonce)
            record("replay", True, "")

        # 6. approval binding
        approval = package.get("humanApproval", {})
        if approval.get("required"):
            if not approval.get("approvalSignature"):
                record("approval_binding", False, "required approval missing")
            elif approver_public_key_hex and _HAS_NACL:
                payload = {
                    "decisionId": package["decisionId"],
                    "approverId": approval.get("approverId"),
                    "approvedAt": approval.get("approvedAt"),
                    "note": approval.get("note"),
                }
                ok = self._verify_ed25519(
                    payload, approval["approvalSignature"], approver_public_key_hex
                )
                record("approval_binding", ok, "" if ok else "approval signature mismatch")
            else:
                record("approval_binding", False, "cannot verify approval signature")
        else:
            record("approval_binding", True, "no approval required")

        # 7. outcome
        recorded_status = package.get("execution", {}).get("status")
        if executor_outcome is not None:
            expected = "executed" if executor_outcome else "not_executed"
            ok = recorded_status == expected
            record("outcome", ok, f"recorded {recorded_status}, observed {expected}")
        else:
            record("outcome", False, "executor outcome not provided")

        verified = all(c["ok"] for c in checks)
        return {"verified": verified, "checks": checks}

    def _check_required_fields(self, package: dict) -> None:
        required = [
            "specVersion",
            "decisionId",
            "issuedAt",
            "expiresAt",
            "agent",
            "action",
            "policy",
            "decision",
            "humanApproval",
            "execution",
            "nonce",
            "signature",
        ]
        missing = [f for f in required if f not in package]
        if missing:
            raise VerificationFailure(f"missing required fields: {missing}")
        if package["specVersion"] != "0.1":
            raise VerificationFailure("unsupported specVersion")

    @staticmethod
    def _verify_ed25519(payload: dict, signature_hex: str, public_key_hex: str) -> bool:
        try:
            verify_key = VerifyKey(bytes.fromhex(public_key_hex))
            verify_key.verify(canonical_bytes(payload), bytes.fromhex(signature_hex))
            return True
        except Exception:
            return False


def _parse_iso(value: str) -> datetime:
    value = value.replace("Z", "+00:00")
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt