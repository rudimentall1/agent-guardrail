"""The single implementation of "actually enforce a decision" — check,
maybe route to a human on WARN, run the real action only if not blocked,
report the real outcome back.

``decorator.py``'s ``enforce()`` and ``mcp_enforced_server.py``'s
enforced tool calls are two different *callers* of this — a synchronous
Python function call in one case, an MCP ``tools/call`` message in the
other — but the actual enforcement guarantee (an action that would be
blocked never runs; a WARN a human rejects never runs; the audit trail
and aggregate spend tracking reflect what really happened, not just what
was requested) needs to be exactly the same logic in both places. Two
independent implementations of "when does the real action actually run"
is exactly the kind of thing that quietly drifts apart over time - one
gets a fix the other doesn't - and this is the one place in the whole
project where that would silently reopen the gap this project exists to
close. So there is exactly one implementation, here, and both callers
use it.

Proof layer integration (additive): when ``proof_issuer`` is supplied,
every enforced call additionally produces a signed, independently
verifiable proof chain - a short-lived authorization token committing
to the exact action (hash of agent/tool/arguments) and the active policy
fingerprint, issued *before* the executor runs, plus an execution record
signed *after* it with the real outcome, both bound by a single-use
nonce. A BLOCKed call still gets its auth token (``dec=BLOCK``) as signed
denial evidence, attached to the raised ``BlockedActionError``. A WARN
that runs additionally requires an approval token signed by an
*approver-purpose key* (the engine never holds that private key), so the
resulting chain proves human sign-off. See ``guardrail/proof/proof.py``
and ``guardrail/proof/issuer.py``. With no ``proof_issuer``, behavior is
byte-for-byte the previous version's.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

from guardrail.core.models import ActionRequest, Decision, GuardrailDecision

try:  # Optional dependency, same pattern as oaa.py: the proof layer needs
    # PyJWT + cryptography, which the core guardrail-mcp package doesn't
    # install (``pip install guardrail-mcp[oaa]`` adds both).
    from guardrail.proof.issuer import ProofIssuer
    _HAS_PROOF = True
except ImportError:  # pragma: no cover - exercised only without extras
    ProofIssuer = None  # type: ignore[assignment, misc]
    _HAS_PROOF = False


class BlockedActionError(Exception):
    def __init__(self, decision: GuardrailDecision, proof: Optional["ProofContext"] = None):
        self.decision = decision
        # Signed denial evidence when the proof layer is active: an auth
        # token with dec=BLOCK, committing to the exact action that was
        # refused and the policy version that refused it. None without a
        # proof_issuer, exactly as before.
        self.proof = proof
        super().__init__(f"Action blocked by policy: {decision.explanation}")


@dataclass
class ProofContext:
    """Everything the proof layer signed for one enforced call."""
    auth_token: str
    nonce: str
    approval_token: Optional[str] = None
    execution_token: Optional[str] = None   # present once the action ran
    outcome: Optional[str] = None           # "success" | "error" | None
    warn_unapproved: bool = False          # operator explicitly allowed
    # this WARN to run without human sign-off; the execution record
    # carries wua:true and the chain verifies with human_approved=False.


@dataclass
class EnforcementResult:
    decision: GuardrailDecision
    result: Any
    proof: Optional[ProofContext] = None
    # ``proof`` is None unless a proof_issuer was supplied; when present,
    # proof.execution_token + proof.auth_token are what a third party
    # verifies with verify_chain(auth, execution, keyring) using only the
    # published JWKS.


def run_enforced(
    engine,
    request: ActionRequest,
    executor: Callable[[ActionRequest], Any],
    on_warn: Optional[Callable[[GuardrailDecision], bool]] = None,
    proof_issuer: Optional["ProofIssuer"] = None,
) -> EnforcementResult:
    """Evaluate ``request``, then run ``executor(request)`` only if the
    decision doesn't block it — and only ``executor``, nothing else, is
    what actually performs the real action, regardless of caller.

    Raises ``BlockedActionError`` (never calls ``executor``) when the
    decision is BLOCK, or when it's WARN and ``on_warn`` returns False.
    Without an ``on_warn`` callback, WARN allows execution to proceed -
    same documented trade-off as ``decorator.enforce()`` always had; set
    one for any tool where a human should be in the loop first (see
    ``confirmation/cli_ui.py`` and ``confirmation/web_ui.py``). NOTE with
    ``proof_issuer`` active: a WARN that runs *without* an approval token
    produces a chain ``verify_chain`` will reject ("WARN executed without
    human approval") unless the operator explicitly allowed unapproved
    WARNs - the proof layer makes that pre-existing gap visible instead
    of silently accepting it. For WARN-gated tools under proofs, supply
    ``on_warn`` plus the issuer's approval collector.

    Always reports the real outcome back to ``engine.record_outcome()`` -
    "success" if ``executor`` returned without raising, "error" if it
    raised (the exception still propagates after that). This is what
    keeps the audit trail, aggregate spend tracking (see
    ``storage/aggregate_spend.py``), and "known agent" status (see
    ``engine._is_known_agent``) honest: none of them count a BLOCKed or
    genuinely-failed action as if it had really happened.
    """
    decision = engine.evaluate(request)

    proof: Optional[ProofContext] = None
    if proof_issuer is not None and _HAS_PROOF:
        proof = proof_issuer.issue_auth(request, decision)

    if decision.decision == Decision.BLOCK:
        raise BlockedActionError(decision, proof=proof)

    if decision.decision == Decision.WARN and on_warn is not None:
        if not on_warn(decision):
            raise BlockedActionError(decision, proof=proof)
        # The human said yes through on_warn; when the proof layer is
        # active, additionally collect their *signature* over the same
        # nonce/action (the approval UI signs with the approver's key).
        if proof_issuer is not None and _HAS_PROOF and proof is not None:
            proof_issuer.attach_approval(request, decision, proof)

    try:
        result = executor(request)
    except Exception:
        engine.record_outcome(decision.request_id, "error")
        if proof_issuer is not None and _HAS_PROOF and proof is not None:
            proof_issuer.issue_execution(request, decision, proof, "error", None)
        raise
    engine.record_outcome(decision.request_id, "success")
    if proof_issuer is not None and _HAS_PROOF and proof is not None:
        proof_issuer.issue_execution(request, decision, proof, "success", result)
    return EnforcementResult(decision=decision, result=result, proof=proof)