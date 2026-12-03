# Proof of Controlled Execution — Specification v0.1

> Working draft. Not a standard. No external adoptions yet.
> Codename "veto" is an internal codename, not a public brand.

## Problem

A signed ALLOW decision alone proves nothing about execution. Without binding the
decision to the exact action, the policy that authorized it, the approvals collected,
and the real outcome, the result is a signed decision log — not proof of controlled
execution.

## Principles

1. **The model proposes. Policy decides. The executor enforces. The proof verifies.**
2. Authority derives from the owner's policy, never from the model's decision.
3. Autonomy is allowed within pre-approved bounds (e.g. payment under a limit) —
   the mandate comes from policy, not from the model.
4. Fail closed. Missing data in a proof package is a verification failure, not a warning.

## Proof Package (canonical JSON)

```json
{
  "specVersion": "0.1",
  "decisionId": "uuid-v7",
  "issuedAt": "ISO-8601 UTC",
  "expiresAt": "ISO-8601 UTC",
  "agent": {
    "id": "string",
    "executorId": "string"
  },
  "action": {
    "tool": "string",
    "argsHash": "sha256(canonical_json(args))",
    "argsSummary": "human-readable, no secrets"
  },
  "policy": {
    "policyId": "string",
    "policyVersionHash": "sha256(canonical_json(policy))",
    "matchedRules": ["rule ids that fired"]
  },
  "decision": "ALLOW | BLOCK | WARN",
  "humanApproval": {
    "required": true,
    "approverId": "string",
    "approvedAt": "ISO-8601 UTC",
    "approvalSignature": "ed25519 signature over approval payload"
  },
  "execution": {
    "status": "executed | not_executed | error",
    "resultHash": "sha256(canonical_json(result))",
    "txRef": "chain:txhash or null"
  },
  "nonce": "single-use random",
  "signatures": {
    "issuer": "ed25519 signature over canonical proof",
    "approval": "see humanApproval.approvalSignature"
  }
}
```

## Verification chain (what the verifier checks, in order)

1. **Signatures** — issuer Ed25519 signature over canonical JSON; separate human
   approval signature if `humanApproval.required` is true.
2. **Action binding** — `argsHash` matches the action actually presented to the executor.
3. **Policy binding** — `policyVersionHash` matches the policy that produced the decision.
4. **Freshness** — `issuedAt` / `expiresAt` window valid at verification time.
5. **Replay** — `nonce` unused; single-use. A replay attempt is recorded, not ignored.
6. **Approval binding** — human approval, when required, is signed by the expected
   approver and bound to this exact `decisionId`.
7. **Outcome** — `execution.status` matches the real executor outcome. For on-chain
   actions, `txRef` is resolved against the chain and its event/receipt is compared.

## What this proves — and what it does NOT

**Proves:** the decision was produced by a specific policy version, bound to a specific
action, within a validity window, with required human approval, and the recorded
outcome matches what actually happened.

**Does NOT prove:**
- the honesty of the policy author or key holder;
- that the off-chain data fed into the decision was truthful or complete;
- that no alternative execution path bypassed the executor (out-of-scope guarantees
  are the integrator's responsibility — see `enforce()` placement);
- trustworthiness of the issuer (see Open questions: key discovery).

## Open questions (must be resolved before v0.2)

- **Trusted key discovery:** how does a verifier obtain the issuer's trusted public
  key? (key registry, x509, DID, pinned config — undecided).
- **Key rotation and revocation:** no mechanism specified yet.
- **Cross-verifier interop:** a third-party verifier must verify without access to
  the issuer's internal audit DB. `txRef`-based and receipt-based variants need a
  unified envelope.

## Status

| Component | Status |
|---|---|
| This specification | Draft v0.1 — single-author, no external adoption |
| Reference signer implementation | Not yet implemented (see `proof/` package, planned) |
| Verifier | Planned — pattern from `portamargin/scripts/verify-live-case.js` |

This specification is honest about its limits: it is a draft with known open
questions, not a ratified multi-vendor standard.
