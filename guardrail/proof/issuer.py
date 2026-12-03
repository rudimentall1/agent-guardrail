"""ProofIssuer: the glue between ``enforcement.run_enforced`` and the
proof token format in ``proof.py``.

``run_enforced`` owns the *order of operations* (auth before the executor
runs, approval after a human says yes, execution after the real outcome
exists). This class owns the *signing details* (which key, which claims,
which TTL), so decorator.py, mcp_enforced_server.py and any future
caller get identical tokens from the identical single enforcement
implementation.

Design decision - who holds which key:

- The **issuer key** (purpose="issuer") signs auth and execution tokens.
  The engine operator holds it; it lives in the Keyring, and the
  verifier needs only its public half from the published JWKS.
- The **approver key** (purpose="approver") signs human approvals. Its
  *private half is never given to the engine*: an operator whose issuer
  key is compromised must not be able to forge human sign-off, so the
  approval is signed out-of-band (the confirmation UI, a signing
  service, a hardware token) and handed back as a finished token.
  ``collect_approval_fn`` is the extension point for that: by default it
  fails closed, because a default that silently accepted an *unsigned*
  "approved" would be the exact gap this layer exists to close.

WARN-without-approval semantics, made honest and machine-readable: when
a WARN runs and no approval token was collected, the execution record
carries ``wua: true`` ("warn unapproved, acknowledged") - but ONLY when
the operator explicitly set ``allow_unapproved_warn``. The chain still
verifies (the action genuinely happened, so hiding it would be worse),
and ``verify_chain`` reports ``human_approved=False`` for it, so any
verifier can distinguish chains that had real human sign-off from
chains the operator explicitly chose to let through. A WARN chain
carrying *neither* an approval token nor ``wua`` fails verification:
that combination means the operator never made the choice and the proof
layer must not invent it.
"""
from __future__ import annotations

from typing import Any, Callable, Optional

from guardrail.core.models import ActionRequest, GuardrailDecision
from guardrail.proof.keyring import Keyring
from guardrail.proof.proof import (
    DEFAULT_AUTH_TTL_SECONDS,
    DEFAULT_EXECUTION_TTL_SECONDS,
    ProofTokenError,
    action_hash,
    auth_token,
    execution_token,
    sign_approval_with_private_key,  # re-exported for approval UIs
)

ApprovalCollector = Callable[[ActionRequest, GuardrailDecision, str, str], Optional[str]]
# (request, decision, nonce, action_hash) -> approval token or None

__all__ = [
    "ProofIssuer", "ApprovalCollector", "sign_approval_with_private_key",
]


class ProofIssuer:
    """Owns the Keyring and signs the three token phases. One instance
    per engine/process; thread-safe through the Keyring's lock."""

    def __init__(
        self,
        keyring: Keyring,
        issuer_id: str,
        executor_id: str = "guardrail-enforced-executor",
        *,
        policy: Any = None,
        auth_ttl_seconds: int = DEFAULT_AUTH_TTL_SECONDS,
        execution_ttl_seconds: int = DEFAULT_EXECUTION_TTL_SECONDS,
        collect_approval_fn: Optional[ApprovalCollector] = None,
        allow_unapproved_warn: bool = False,
    ):
        self.keyring = keyring
        self.issuer_id = issuer_id
        self.executor_id = executor_id
        self.policy = policy
        self.auth_ttl_seconds = auth_ttl_seconds
        self.execution_ttl_seconds = execution_ttl_seconds
        self.collect_approval_fn = collect_approval_fn
        self.allow_unapproved_warn = allow_unapproved_warn

    # -- phase 1: authorization -----------------------------------------

    def issue_auth(self, request: ActionRequest, decision: GuardrailDecision) -> Any:
        """Sign the authorization token *before* the executor runs.
        Returns a ProofContext (defined in enforcement.py; imported
        locally to avoid a circular import at module load)."""
        from guardrail.enforcement import ProofContext  # local import, breaks the cycle

        if self.policy is None:
            raise ProofTokenError(
                "ProofIssuer needs the engine's live policy for fingerprinting - "
                "construct with ProofIssuer.from_engine(engine, keyring, ...)"
            )

        token, nonce = auth_token(
            keyring=self.keyring,
            agent_id=request.agent_id,
            tool_name=request.tool_name,
            arguments=request.arguments,
            decision_value=decision.decision.value,
            policy=self.policy,
            request_id=decision.request_id,
            ttl_seconds=self.auth_ttl_seconds,
        )
        return ProofContext(auth_token=token, nonce=nonce)

    # -- human approval --------------------------------------------------

    def attach_approval(
        self, request: ActionRequest, decision: GuardrailDecision, proof: Any
    ) -> None:
        """Called after ``on_warn`` returned True (a human approved via
        the existing confirmation UI). Collects the human's *signature*:
        calls ``collect_approval_fn`` with the nonce and action hash, and
        expects back a signed approval token. Without a collector, or
        with one that returns None, this fails closed unless the operator
        explicitly set ``allow_unapproved_warn`` - in which case the
        execution record carries ``wua: true`` and the chain verifies
        with ``human_approved=False``, honestly.

        The approval is deliberately NOT signed here: the approver's
        private key must not live in the engine process, so the engine
        can only *receive* a finished token (see
        ``sign_approval_with_private_key`` for the signing side, which
        the approval UI calls)."""
        if self.collect_approval_fn is not None:
            ah = action_hash(request.agent_id, request.tool_name, request.arguments)
            approval = self.collect_approval_fn(request, decision, proof.nonce, ah)
            if approval is not None:
                proof.approval_token = approval
                return
        # No collector, or the collector returned None:
        if not self.allow_unapproved_warn:
            raise ProofTokenError(
                "A WARN action ran without human approval evidence: supply "
                "collect_approval_fn (bind the confirmation UI to sign with the "
                "approver's private key) or set allow_unapproved_warn=True to "
                "acknowledge and record that no approval signature exists."
            )
        proof.warn_unapproved = True

    # -- phase 2: execution ---------------------------------------------

    def issue_execution(
        self,
        request: ActionRequest,
        decision: GuardrailDecision,
        proof: Any,
        outcome: str,
        result: Any,
    ) -> None:
        """Sign the execution record *after* the executor ran (or
        raised), embedding the approval token if one was collected (or
        the ``wua`` marker if the operator allowed an unapproved WARN),
        so ``verify_chain`` can bind the chain by nonce and action hash."""
        proof.execution_token = execution_token(
            keyring=self.keyring,
            agent_id=request.agent_id,
            tool_name=request.tool_name,
            arguments=request.arguments,
            request_id=decision.request_id,
            nonce=proof.nonce,
            outcome=outcome,
            result=result,
            executor_id=self.executor_id,
            approval_token_value=proof.approval_token,
            warn_unapproved=getattr(proof, "warn_unapproved", False),
            ttl_seconds=self.execution_ttl_seconds,
        )
        proof.outcome = outcome

    # -- construction ----------------------------------------------------

    @classmethod
    def from_engine(
        cls,
        engine,
        keyring: Keyring,
        issuer_id: str,
        executor_id: str = "guardrail-enforced-executor",
        **kwargs: Any,
    ) -> "ProofIssuer":
        """Build a ProofIssuer bound to a live GuardrailEngine, so every
        token's ``pol`` claim fingerprints the engine's *current*
        policy. This is the recommended constructor."""
        return cls(
            keyring=keyring,
            issuer_id=issuer_id,
            executor_id=executor_id,
            policy=engine.policy,
            **kwargs,
        )