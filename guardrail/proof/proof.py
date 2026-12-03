"""Two-phase proof tokens: a signed authorization *before* the action, an
optional separate human approval, and a signed execution record *after*
it - bound together by one nonce, so a verifier can prove not just
"the policy said ALLOW" but "this exact action, under this exact policy
version, with this human's sign-off, actually ran, and this is what it
produced."

Why two phases. A single signed ALLOW proves nothing about execution:
the agent could present the token, then do something else. So the
authorization token (phase 1) commits to the *exact* action - hash of
the tool, arguments, agent identity, policy version, and a fresh nonce -
and the execution token (phase 2) is only issued after the real
executor ran, recording the real outcome ("success"/"error"), a hash of
the real result, and re-stating the same nonce. The verifier checks the
two hashes agree and the nonce matches, so a chain cannot be replayed
or retargeted: the same auth token can never justify a different action.

Claims bound into the tokens:

- ``typ``    - "auth" | "approval" | "execution"
- ``prf``    - "guardrail-proof/1", this format's identifier (carried in
               the *claims*, signed - a verifier rejects tokens whose
               signed format claim doesn't match)
- ``act``    - "tool:<name>", the requested action (auth/execution)
- ``ah``     - action hash: SHA-256 over canonical JSON of {agent_id,
               tool_name, arguments} (canonical = recursively sorted
               keys; a *hash*, not the raw arguments, so arguments with
               secrets never leave the process)
- ``pol``    - fingerprint (sha256) of the policy object that produced
               the decision - which policy version authorized this
- ``dec``    - ALLOW / WARN / BLOCK
- ``nnc``    - single-use nonce (secrets.token_hex(16)), the thread
               that ties auth, approval and execution together
- ``req``    - the engine's request_id, joining the on-disk audit row
- ``out``    - real outcome, "success" | "error" (execution only)
- ``rh``     - hash of the executor's real result value (execution only)
- ``ex``     - executor identity, who actually performed the action
- ``apt``    - embedded human approval token, when one was collected
- ``wua``    - "warn unapproved, acknowledged": the operator explicitly
               allowed this WARN to run without human sign-off; the
               chain verifies with human_approved=False, honestly
- ``kid`` (header) - which keyring key signed this

Human approvals are signed with a *separate key* (``purpose="approver"``)
so an approval token signed by the issuer key is rejected by the
verifier - the engine operator cannot silently forge human sign-off
with their own signing key.

This format is guardrail-proprietary (``guardrail-proof/1``), not a
claim of the vendored OAA v0.1 draft being a standard.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

import jwt

from guardrail.proof.keyring import PURPOSE_APPROVER, PURPOSE_ISSUER, Keyring

PROOF_FORMAT = "guardrail-proof/1"
DEFAULT_AUTH_TTL_SECONDS = 900        # authorization is short-lived: it
# should not outlive the window in which the agent is expected to act
DEFAULT_EXECUTION_TTL_SECONDS = 86400  # the execution record is evidence
# for auditing; a longer TTL keeps it verifiable long enough to matter
VALID_OUTCOMES = {"success", "error"}


class ProofTokenError(Exception):
    """Raised when a proof token or chain fails structural or
    cryptographic verification."""


# -- canonical hashing -------------------------------------------------

def _canonical_json(value: Any) -> str:
    """Stable JSON serialization: keys recursively sorted, fixed
    separators, ints kept as ints. locale-independent by construction."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def action_hash(agent_id: str, tool_name: str, arguments: Dict[str, Any]) -> str:
    """SHA-256 over the canonical JSON of the exact requested action.
    Two calls hash equal iff agent, tool and arguments are equal
    (recursively key-order-insensitive)."""
    payload = {"agent_id": agent_id, "tool_name": tool_name, "arguments": arguments}
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def policy_fingerprint(policy: Any) -> str:
    """Stable fingerprint of the *effective* policy: the loaded rule
    objects as dataclasses, serialized through their ``__dict__`` so a
    change in any rule - even one the YAML diff doesn't obviously show
    - changes the fingerprint. The fingerprint is published in tokens,
    never the policy itself."""
    def to_primitive(obj: Any) -> Any:
        if hasattr(obj, "__dict__"):
            return {k: to_primitive(v) for k, v in obj.__dict__.items()}
        if isinstance(obj, dict):
            return {k: to_primitive(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [to_primitive(v) for v in obj]
        return obj
    return "sha256:" + hashlib.sha256(
        _canonical_json(to_primitive(policy)).encode("utf-8")
    ).hexdigest()


def _result_hash(result: Any) -> str:
    """SHA-256 over the canonical serialization of the executor's real
    result value (typically a dict with a tx hash / response id)."""
    return "sha256:" + hashlib.sha256(_canonical_json(result).encode("utf-8")).hexdigest()


def _new_nonce() -> str:
    return secrets.token_hex(16)


# -- issuing ----------------------------------------------------------

def auth_token(
    *,
    keyring: Keyring,
    agent_id: str,
    tool_name: str,
    arguments: Dict[str, Any],
    decision_value: str,
    policy: Any,
    request_id: str,
    ttl_seconds: Optional[int] = DEFAULT_AUTH_TTL_SECONDS,
) -> Tuple[str, str]:
    """Phase 1: sign the *authorization* - issued before the executor
    runs, committing to the exact action via its hash. Returns
    ``(token, nonce)``: keep the nonce; the approval and execution
    tokens must restate it for the chain to verify."""
    claims: Dict[str, Any] = {
        "typ": "auth",
        "prf": PROOF_FORMAT,
        "sub": agent_id,
        "act": f"tool:{tool_name}",
        "ah": action_hash(agent_id, tool_name, arguments),
        "pol": policy_fingerprint(policy),
        "dec": decision_value,
        "nnc": _new_nonce(),
        "req": request_id,
    }
    now = int(time.time())
    claims["iat"] = now
    if ttl_seconds is not None:
        claims["exp"] = now + ttl_seconds
    kid = keyring.active_issuer_kid()
    pem = keyring.private_key_for(kid)
    token = jwt.encode(claims, pem, algorithm="EdDSA", headers={"kid": kid})
    return token, claims["nnc"]


def sign_approval_with_private_key(
    *,
    nonce: str,
    approver_id: str,
    request_id: str,
    action_hash_value: str,
    private_key_pem: bytes,
    approver_kid: str,
    ttl_seconds: Optional[int] = DEFAULT_AUTH_TTL_SECONDS,
) -> str:
    """Sign a human approval with the approver's own private key, under
    their own ``kid``. The engine never holds approver private keys -
    that's the point: the operator's signing key must not be able to
    forge human sign-off. The approval UI (a human's machine, a signing
    service) holds the approver's key, calls this, and hands the token
    back. The verifier checks the ``kid`` against the keyring with
    purpose=approver, which is where the issuer/approver separation is
    actually enforced."""
    if not nonce:
        raise ProofTokenError("approval must be bound to an auth token's nonce")
    claims: Dict[str, Any] = {
        "typ": "approval",
        "prf": PROOF_FORMAT,
        "sub": approver_id,
        "ah": action_hash_value,
        "nnc": nonce,
        "req": request_id,
    }
    now = int(time.time())
    claims["iat"] = now
    if ttl_seconds is not None:
        claims["exp"] = now + ttl_seconds
    return jwt.encode(claims, private_key_pem, algorithm="EdDSA", headers={"kid": approver_kid})


def execution_token(
    *,
    keyring: Keyring,
    agent_id: str,
    tool_name: str,
    arguments: Dict[str, Any],
    request_id: str,
    nonce: str,
    outcome: str,
    result: Any,
    executor_id: str,
    approval_token_value: Optional[str] = None,
    warn_unapproved: bool = False,
    ttl_seconds: Optional[int] = DEFAULT_EXECUTION_TTL_SECONDS,
) -> str:
    """Phase 2: signed execution record, issued only after the real
    executor ran (or raised). Records the real outcome, a hash of the
    real result, and restates the same nonce and action hash as the auth
    token. When the decision was WARN and a human approved it, pass the
    approval token so the verifier can bind human sign-off into the
    chain. When the operator explicitly allowed an unapproved WARN, pass
    ``warn_unapproved=True`` and the record carries ``wua: true`` - the
    chain verifies with human_approved=False, honestly, instead of
    failing or silently claiming sign-off that doesn't exist."""
    if outcome not in VALID_OUTCOMES:
        raise ProofTokenError(f"outcome must be one of {sorted(VALID_OUTCOMES)}, got {outcome!r}")
    if not nonce:
        raise ProofTokenError("execution token must be bound to an auth token's nonce")
    if warn_unapproved and approval_token_value is not None:
        raise ProofTokenError(
            "warn_unapproved and an approval token are mutually exclusive - "
            "a chain cannot both have human sign-off and lack it"
        )
    claims: Dict[str, Any] = {
        "typ": "execution",
        "prf": PROOF_FORMAT,
        "sub": agent_id,
        "act": f"tool:{tool_name}",
        "ah": action_hash(agent_id, tool_name, arguments),
        "nnc": nonce,
        "req": request_id,
        "out": outcome,
        "rh": _result_hash(result),
        "ex": executor_id,
    }
    if approval_token_value is not None:
        claims["apt"] = approval_token_value
    if warn_unapproved:
        claims["wua"] = True
    now = int(time.time())
    claims["iat"] = now
    if ttl_seconds is not None:
        claims["exp"] = now + ttl_seconds
    kid = keyring.active_issuer_kid()
    pem = keyring.private_key_for(kid)
    return jwt.encode(claims, pem, algorithm="EdDSA", headers={"kid": kid})


# -- verification ------------------------------------------------------

def _verify_token(
    token: str,
    keyring: Keyring,
    *,
    expected_typ: str,
    purpose: str,
) -> Dict[str, Any]:
    """Decode + signature-verify a token under its header ``kid``,
    enforcing the approver/issuer purpose separation, expiry, and the
    signed proof-format claim.

    Note on ``prf``: the format identifier lives in the *signed claims*,
    not the (unverified-before-signature-check) header - a tampered
    format claim fails either the signature check or the claims check
    below, and there is nothing trustable to read from the header other
    than the ``kid`` needed to pick the verification key."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise ProofTokenError("malformed token") from exc
    kid = header.get("kid")
    if not kid:
        raise ProofTokenError("token header is missing kid")
    public_pem = keyring.public_key_for(kid, purpose=purpose)
    try:
        claims = jwt.decode(token, public_pem, algorithms=["EdDSA"])
    except jwt.ExpiredSignatureError as exc:
        raise ProofTokenError(f"{expected_typ} token expired") from exc
    except jwt.PyJWTError as exc:
        raise ProofTokenError(f"invalid {expected_typ} token signature") from exc
    if claims.get("prf") != PROOF_FORMAT:
        raise ProofTokenError(f"unsupported proof format {claims.get('prf')!r}")
    if claims.get("typ") != expected_typ:
        raise ProofTokenError(
            f"token is of type {claims.get('typ')!r}, expected {expected_typ!r}"
        )
    return claims


@dataclass
class VerifiedChain:
    agent_id: str
    tool_name: str
    action_hash: str
    decision: str
    policy_ref: str
    nonce: str
    request_id: str
    outcome: str
    result_hash: str
    executor_id: str
    human_approved: bool
    approver_id: Optional[str]


def verify_chain(
    auth: str,
    execution: str,
    keyring: Keyring,
) -> VerifiedChain:
    """Verify an auth + execution pair as one unit. Fails when:

    - either signature is invalid, expired, revoked, wrong purpose, or
      wrong token type
    - the action hashes disagree (the execution is not the action that
      was authorized)
    - the nonces disagree (the execution is not bound to this auth)
    - the decision was WARN and the chain carries neither a valid
      approval signed by an approver-purpose key nor the operator's
      explicit ``wua`` acknowledgment

    Returns a ``VerifiedChain`` with everything a third party needs to
    audit what happened: agent, tool, action hash, policy fingerprint,
    decision, nonce, outcome, result hash, executor identity, and -
    when present - which human approved it. ``human_approved`` is False
    but the chain still verifies when the operator explicitly allowed
    the unapproved WARN (``wua``), which is exactly the distinction an
    auditor needs: no chain anywhere claims human sign-off it can't
    prove.
    """
    a = _verify_token(auth, keyring, expected_typ="auth", purpose=PURPOSE_ISSUER)
    e = _verify_token(execution, keyring, expected_typ="execution", purpose=PURPOSE_ISSUER)

    if a.get("ah") != e.get("ah"):
        raise ProofTokenError("action hash mismatch: execution is not bound to this authorization")
    if a.get("nnc") != e.get("nnc"):
        raise ProofTokenError("nonce mismatch: execution is not bound to this authorization")
    if a.get("req") != e.get("req"):
        raise ProofTokenError("request id mismatch between auth and execution tokens")

    approval: Optional[Dict[str, Any]] = None
    embedded = e.get("apt")
    if embedded is not None:
        # verify the embedded approval with approver-purpose enforcement:
        # an approval signed by an issuer key fails here, by construction
        approval = _verify_token(embedded, keyring, expected_typ="approval", purpose=PURPOSE_APPROVER)
        if approval.get("nnc") != a.get("nnc"):
            raise ProofTokenError("approval nonce does not match the auth token's nonce")
        if approval.get("ah") != a.get("ah"):
            raise ProofTokenError("approval action hash does not match the auth token's action hash")

    human_approved = approval is not None
    warn_acknowledged = bool(e.get("wua"))
    decision_value = a.get("dec")
    if decision_value == "WARN" and not human_approved and not warn_acknowledged:
        raise ProofTokenError(
            "WARN decision executed without a human approval signed by an "
            "approver key, and without the operator's wua acknowledgment"
        )

    return VerifiedChain(
        agent_id=a["sub"],
        tool_name=str(a.get("act", "")).removeprefix("tool:"),
        action_hash=a["ah"],
        decision=decision_value,
        policy_ref=a["pol"],
        nonce=a["nnc"],
        request_id=a["req"],
        outcome=e["out"],
        result_hash=e["rh"],
        executor_id=e["ex"],
        human_approved=human_approved,
        approver_id=(approval or {}).get("sub"),
    )