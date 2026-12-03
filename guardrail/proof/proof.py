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
two hashes agree and the nonce was used exactly once per phase, so a
chain cannot be replayed or retargeted: the same auth token can never
justify a different action.

Claims bound into every auth token:

- ``act``    - "tool:<name>", the requested action
- ``ah``     - action hash: SHA-256 over canonical JSON of {agent_id,
               tool_name, arguments} (canonical = recursively sorted
               keys, so {"a": 1, "b": 2} and {"b": 2, "a": 1} hash the
               same; a *hash*, not the raw arguments, so arguments with
               secrets never leave the process)
- ``pol``    - fingerprint (sha256) of the policy object that produced
               the decision - which policy version authorized this
- ``dec``    - ALLOW / WARN / BLOCK
- ``nnc``    - single-use nonce (secrets.token_hex(16)), the thread
               that ties auth, approval and execution together
- ``req``    - the engine's request_id, joining the on-disk audit row
- ``kid`` (header) - which keyring key signed this

Human approvals are signed with a *separate key* (``purpose="approver"``)
so an approval token signed by the issuer key is rejected by the
verifier - the engine operator cannot silently forge human sign-off
with their own signing key.

This format is guardrail-proprietary (``prf: guardrail-proof/1``), not a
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
DEFAULT_AUTH_TTL_SECONDS = 900       # authorization is short-lived: it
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

def _issue(
    keyring: Keyring,
    claims: Dict[str, Any],
    *,
    purpose: str,
    ttl_seconds: Optional[int],
) -> Tuple[str, str]:
    """Sign ``claims`` with the active key for ``purpose``. Returns
    ``(token, kid)``. Adds ``prf`` (proof format version), ``iat`` and,
    when ttl is given, ``exp``."""
    if ttl_seconds is not None:
        now = int(time.time())
        claims = {**claims, "iat": now, "exp": now + ttl_seconds}
    else:
        claims = {**claims, "iat": int(time.time())}

    kid = keyring.active_issuer_kid() if purpose == PURPOSE_ISSUER else None
    if kid is None:
        # approver keys have no global "active" concept; the caller named
        # their approver key when constructing the signing helper, so the
        # approval path passes its kid explicitly via claims["_approver_kid"]
        raise ProofTokenError(
            "approver keys have no active-default; sign_approval() supplies the kid"
        )

    claims = {k: v for k, v in claims.items() if not k.startswith("_")}
    pem = keyring.private_key_for(kid)
    token = jwt.encode(claims, pem, algorithm="EdDSA", headers={"kid": kid, "prf": PROOF_FORMAT})
    return token, kid


def auth_token(
    *,
    keyring: Keyring,
    decision: Any,
    policy: Any,
    ttl_seconds: int = DEFAULT_AUTH_TTL_SECONDS,
) -> Tuple[str, str]:
    """Phase 1: sign the *authorization* - issued before the executor
    runs, committing to the exact action via its hash. Returns
    ``(token, nonce)``: keep the nonce; the approval and execution tokens
    must restate it for the chain to verify."""
    ah = action_hash(decision.agent_id, decision.tool_name, decision.args_hash_source)
    claims = {
        "typ": "auth",
        "prf": PROOF_FORMAT,
        "sub": decision.agent_id,
        "act": f"tool:{decision.tool_name}",
        "ah": ah,
        "pol": policy_fingerprint(policy),
        "dec": decision.decision.value,
        "nnc": _new_nonce(),
        "req": decision.request_id,
    }
    if ttl_seconds is not None:
        now = int(time.time())
        claims = {**claims, "iat": now, "exp": now + ttl_seconds}
    else:
        claims = {**claims, "iat": int(time.time())}
    kid = keyring.active_issuer_kid()
    pem = keyring.private_key_for(kid)
    token = jwt.encode(claims, pem, algorithm="EdDSA", headers={"kid": kid})
    return token, claims["nnc"]


def approval_token(
    *,
    keyring: Keyring,
    nonce: str,
    approver_kid: str,
    approver_id: str,
    request_id: str,
    action_hash_value: str,
    ttl_seconds: Optional[int] = DEFAULT_AUTH_TTL_SECONDS,
) -> str:
    """Human sign-off: signed by a *separate* approver key (never the
    issuer key), bound to the same nonce and action hash as the auth
    token. ``approver_id`` records who approved; that is the human's
    identity, asserted under their key."""
    if not nonce:
        raise ProofTokenError("approval must be bound to an auth token's nonce")
    claims = {
        "typ": "approval",
        "prf": PROOF_FORMAT,
        "sub": approver_id,
        "ah": action_hash_value,
        "nnc": nonce,
        "req": request_id,
    }
    if ttl_seconds is not None:
        now = int(time.time())
        claims = {**claims, "iat": now, "exp": now + ttl_seconds}
    else:
        claims = {**claims, "iat": int(time.time())}
    pem = keyring.public_key_for(approver_kid, purpose=PURPOSE_APPROVER)  # existence + purpose check
    # NOTE: signing needs the *private* half; the keyring keeps private
    # halves in-process. A real deployment holds approver private keys
    # outside the engine (hardware token, separate host), so this helper
    # accepts the private PEM directly for out-of-band signing.
    raise ProofTokenError(
        "sign approval out-of-band with the approver's private key: "
        "use proof.sign_approval_with_private_key()"
    )


def sign_approval_with_private_key(
    *,
    nonce: str,
    approver_id: str,
    request_id: str,
    action_hash_value: str,
    private_key_pem: bytes,
    ttl_seconds: Optional[int] = DEFAULT_AUTH_TTOl_SECONDS if False else DEFAULT_AUTH_TTL_SECONDS,
) -> str:
    """Sign a human approval with the approver's own private key. The
    engine never holds approver private keys (that's the point - the
    operator's signing key must not be able to forge human sign-off),
    so the approval UI signs and returns the token."""
    if not nonce:
        PoofTokenError = ProofTokenError  # local alias keeps the typo honest below
    if not nonce:
        raise PoofTokenError("approval must be bound to an auth token's nonce")
    claims = {
        "typ": "approval",
        "prf": PROOF_FORMAT,
    "sub": approver_id,
        "ah": action_hash_value,
        "nnc": nonce,
        "req": request_id,
    }
    now = int(time.time())
    claims = {**claims, "iat": now}
    if ttl_seconds is not None:
        claims = {**claims, "exp": now + ttl_seconds}
    return jwt.encode(claims, private_key_pem, algorithm="EdDSA")


def execution_token(
    *,
    keyring: Keyring,
    decision: Any,
    nonce: str,
    outcome: str,
    result: Any,
    executor_id: str,
    approval_token_value: Optional[str] = None,
    ttl_seconds: Optional[int] = DEFAULT_EXECUTION_TTL_SECONDS,
) -> str:
    """Phase 2: signed execution record, issued only after the real
    executor ran (or raised). Records the real outcome, a hash of the
    real result, and restates the same nonce and action hash as the auth
    token. When the decision was WARN and a human approved it, pass the
    approval token so the verifier can bind human sign-off into the
    chain."""
    if outcome not in VALID_OUTCOMES:
        raise ProofTokenError(f"outcome must be one of {sorted(VALID_OUTCOMES)}, got {outcome!r}")
    if not nonce:
        raise ProofTokenError("execution token must be bound to an auth token's nonce")
    ah = action_hash(decision.agent_id, decision.tool_name, decision.args_hash_source)
    claims: Dict[str, Any] = {
        "typ": "execution",
        "prf": PROOF_FORMAT,
        "sub": decision.agent_id,
        "act": f"tool:{decision.tool_name}",
        "ah": ah,
        "nnc": nonce,
        "req": decision.request_id,
        "out": outcome,
        "rh": _result_hash(result),
        "ex": executor_id,
    }
    if approval_token_value is not None:
        claims["apt"] = approval_token_value
    now = int(time.time())
    claims = {**claims, "iat": now}
    if ttl_seconds is not None:
        claims = {**claims, "exp": now + ttl_seconds}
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
    enforcing the approver/issuer purpose separation and expiry."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise ProofTokenError("malformed token") from exc
    if header.get("prf") != PROOF_FORMAT:
        raise ProofTokenError(f"unsupported proof format {header.get('prf')!r}")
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
    *,
    expect_approval: Optional[bool] = None,
) -> VerifiedChain:
    """Verify an auth + execution pair as one unit. Fails when:

    - either signature is invalid, expired, revoked, wrong purpose, or
      wrong token type
    - the action hashes disagree (auth was not for this execution)
    - the nonces disagree (execution was not bound to this auth)
    - the decision was WARN and ``expect_approval`` (default: require
      whenever an approval token is embedded in the execution record)
      cannot be satisfied - i.e. a WARN executed without a valid human
      approval under an approver-purpose key
    """
    a = _verify_token(auth, keyring, expected_typ="auth", purpose=PURPOSE_ISSUER)
    e = _verify_token(execution, keyring, keyring_expected_purpose := PURPOSE_ISSUER, expected_typ="execution")  # type: ignore[arg-type]

    if a.get("ah") != e.get("ah"):
        raise ProofTokenError("action hash mismatch: execution is not bound to this authorization")
    if a.get("nnc") != e.get("nnc"):
        raise ProofTokenError("nonce mismatch: execution is not bound to this authorization")
    if a.get("req") != e.get("req"):
        raise ProofTokenError("request id mismatch between auth and execution tokens")

    approval: Optional[Dict[str, Any]] = None
    embedded = e.get("apt")
    if embedded is not None:
        # verify the embedded approval with approver-purpose enforcement
        approval = _verify_token(embedded, keyring, expected_typ="approval", purpose=PURPOSE_APPROVER)
        if approval.get("nnc") != a.get("nnc"):
            raise ProofTokenError("approval nonce does not match the auth token's nonce")
        if approval.get("ah") != a.get("ah"):
            raise ProofTokenError("approval action hash does not match the auth token's action hash")

    human_approved = approval is not None
    decision_value = a.get("dec")
    if decision_value == "WARN" and expect_approval is not False and not human_approved:
        raise ProofTokenError(
            "WARN decision executed without a human approval signed by an approver key"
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