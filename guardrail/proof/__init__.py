"""Guardrail proof layer: signed, independently verifiable evidence of
controlled execution.

Package layout:

- ``guardrail.proof.keyring``  - trusted issuer keys (kid, rotation,
  revocation, JWKS export)
- ``guardrail.proof.proof``     - two-phase proof tokens and the chain
  verifier that ties authorization, human approval and execution
  outcome into one checkable unit
"""
from guardrail.proof.keyring import Keyring, KeyringError
from guardrail.proof.proof import (
    ProofTokenError,
    approval_token,
    auth_token,
    execution_token,
    verify_chain,
)

__all__ = [
    "Keyring", "KeyringError",
    "ProofTokenError", "auth_token", "approval_token", "execution_token",
    "verify_chain",
]