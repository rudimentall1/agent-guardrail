"""Proof of Controlled Execution package (PROOF_SPEC v0.1).

Model proposes. Policy decides. Executor enforces. Proof verifies.

This package provides the signer and verifier for proof packages that bind a
policy decision to the exact action, policy version, human approvals and the
real execution outcome.
"""
from .canonical import args_hash, canonical_bytes, canonical_json, policy_version_hash, sha256_hex
from .signer import ProofSigner
from .verifier import ProofVerifier, VerificationFailure

__all__ = [
    "ProofSigner",
    "ProofVerifier",
    "VerificationFailure",
    "args_hash",
    "canonical_bytes",
    "canonical_json",
    "policy_version_hash",
    "sha256_hex",
]