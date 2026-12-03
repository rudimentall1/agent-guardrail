"""Guardrail proof layer: signed, independently verifiable evidence of
controlled execution.

Package layout:

- ``guardrail.proof.keyring``  - trusted issuer keys (kid, rotation,
  revocation, JWKS export, issuer/approver purpose separation)
- ``guardrail.proof.proof``    - two-phase proof tokens and the chain
  verifier that ties authorization, human approval and execution
  outcome into one checkable unit
- ``guardrail.proof.issuer``   - ProofIssuer glue between the single
  enforcement path (enforcement.run_enforced) and the token format

Quick start:

    from guardrail.proof import Keyring, ProofIssuer, verify_chain

    keyring = Keyring()
    keyring.register("issuer-1", purpose="issuer")
    keyring.register("approver-1", purpose="approver")

    issuer = ProofIssuer.from_engine(engine, keyring, issuer_id="my-app")
    result = run_enforced(engine, request, executor, proof_issuer=issuer)
    chain = verify_chain(result.proof.auth_token,
                         result.proof.execution_token, keyring)

A third party needs only the keyring's public JWKS
(``keyring.public_jwks()``) to verify chains - private keys never leave
the process (and the approver's private key never enters it).
"""
from guardrail.proof.keyring import Keyring, KeyringError
from guardrail.proof.proof import (
    ProofTokenError,
    action_hash,
    auth_token,
    execution_token,
    policy_fingerprint,
    sign_approval_with_private_key,
    verify_chain,
)

__all__ = [
    "Keyring", "KeyringError",
    "ProofTokenError", "action_hash", "auth_token", "execution_token",
    "policy_fingerprint", "sign_approval_with_private_key", "verify_chain",
]