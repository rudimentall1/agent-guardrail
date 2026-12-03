"""Proof-integrated enforcement (PROOF_SPEC v0.1).

Wraps the engine's enforcement semantics with proof generation: decision,
action, policy version, approval and real outcome are bound into one
signed package.

No behavior change: BLOCK still blocks (and records no outcome, matching
run_enforced), WARN still routes to the human, the executor is still the
only path to real execution, and outcomes are reported to the engine on
the same success/error paths. BlockedActionError's signature is
untouched; this module adds a subclass that carries the proof.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from guardrail.core.models import ActionRequest, Decision, GuardrailDecision
from guardrail.enforcement import BlockedActionError

from .signer import ProofSigner


class ProofBlockedActionError(BlockedActionError):
    """BLOCK (or rejected WARN) carrying the signed proof package."""

    def __init__(self, decision: GuardrailDecision, proof: dict):
        super().__init__(decision)
        self.proof = proof


@dataclass
class ProofEnforcementResult:
    decision: GuardrailDecision
    result: Any
    proof: dict = field(default_factory=dict)


def run_enforced_with_proof(engine, request, executor, signer, *, on_warn=None, ttl_seconds=300):
    """Run the enforced action and return a signed proof package alongside.

    Raises ProofBlockedActionError when the action is blocked or a human
    rejects a WARN; the exception carries the signed proof with
    status not_executed.
    """
    decision = engine.evaluate(request)
    matched = [m.rule if hasattr(m, "rule") else str(m) for m in decision.matched_rules]

    human_approval = {"required": False}
    if decision.decision == Decision.WARN:
        human_approval = {
            "required": True,
            "approverId": "on_warn-callback",
            "approvedAt": None,
            "approvalSignature": None,
        }

    package = signer.build_decision_proof(
        agent_id=request.agent_id,
        executor_id=request.tool_name,
        tool=request.tool_name,
        args=request.arguments,
        policy=getattr(engine, "policy_document", None) or {"policyId": "default"},
        matched_rules=matched,
        decision=decision.decision.value,
        human_approval=human_approval,
        ttl_seconds=ttl_seconds,
    )

    if decision.decision == Decision.BLOCK:
        signer.attach_execution_outcome(package, status="not_executed", result=None)
        raise ProofBlockedActionError(decision, package)

    if decision.decision == Decision.WARN and on_warn is not None:
        if not on_warn(decision):
            signer.attach_execution_outcome(package, status="not_executed", result=None)
            raise ProofBlockedActionError(decision, package)

    try:
        result = executor(request)
    except Exception as exc:
        signer.attach_execution_outcome(
            package, status="error", result={"error": str(exc)[:200]}
        )
        engine.record_outcome(decision.request_id, "error")
        raise
    signer.attach_execution_outcome(package, status="executed", result=_safe_result(result))
    engine.record_outcome(decision.request_id, "success")
    return ProofEnforcementResult(decision=decision, result=result, proof=package)


def _safe_result(result: Any) -> dict:
    """Reduce arbitrary executor results to a serializable form."""
    try:
        import json

        if isinstance(result, dict):
            json.dumps(result)
            return result
        return {"value": str(result)[:200]}
    except (TypeError, ValueError):
        return {"value": str(result)[:200]}