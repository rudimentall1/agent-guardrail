# Ecosystem inventory — 2026-12-03

> Honest maturity audit of the components feeding the authority-proof slice.
> This file records what exists, what is published, and what is NOT proven.
> Nothing is deleted. All existing repos keep their history and live hackathon status.

## Source repos (frozen at the commits listed in the branch PR)

| Repo | Component | Real maturity | Known gaps |
|---|---|---|---|
| agent-guardrail | Runtime policy engine, `enforce()` unbypassable integration, human approval web UI, published on PyPI as `guardrail-mcp` 1.0.2 | Real, installable product. 134 tests total (46 unit + engine/audit/integration suites per README breakdown) | PyPI classifies as Beta; no Trusted Publishing provenance; README still cites 46 in the description — sync needed |
| MCP-Security-Check-for-GitHub | CI capability-diff scanner, attack-path engine, GitHub Action, PyPI `mcp-security-check` | Real product with documented open-core commercial strategy | Hosted Pro features not built; prices ($5 individual / $19+ team) proposed, unvalidated |
| agent-guardian-arbitrum | On-chain execution firewall: AgentRegistry (EIP-712, ERC-1271), PolicyRegistry, AgentExecutionGuard, RecoveryGuardian, AgentSmartWallet. 178 tests. Deployed on Arbitrum Sepolia and Arbitrum One | Good asset, NOT production-grade | No real property-based fuzzing (seeded JS loops only); Slither not run against exact commit |
| agentic-wallet-guardian-v3 | Security decision layer for on-chain agents, 112 tests | Solid prototype | Partial overlap with agent-guardrail decision paths; consolidation candidate, not merged yet |
| AttestGuard | Principle reference: "AI recommends, never authorizes", decision hash trail on-chain, proof-gated funding | Principle + contract patterns only; different domain (invoice financing) | Code not portable; the principle is the asset |
| portamargin | Evidence discipline reference: canonical JSON to Keccak commitment, version-bound multi-party approvals, independent read-only verifier (`verify-live-case.js`), verified live Arbitrum Sepolia lifecycle | Demo MVP; NOT a product (own GO gate closed 24 hypotheses as NO-GO) | Verifier pattern is the reusable asset; the product scope is not |
| agent-security-subnet | Bittensor subnet simulations | Research artifact | Kept separate, untouched |
| open-agent-attestation | Vendor-neutral attestation spec | Draft v0.1, single author | No key discovery/rotation spec; no external adoption — must NOT be called a standard |
| x402-attest | Ed25519 signed attestations for agent payment policy decisions | Proof of Concept, self-declared | Not core; patterns only |

## Architecture (accepted decision)

First product = **Runtime Authority + Proof**, built on agent-guardrail as the base repo:

- Runtime Authority — deterministic policy, block-before-execution, human approval
  (existing `guardrail` package, already enforcing).
- Attestation + independent Verifier — new `proof` package, per `docs/PROOF_SPEC.md`.
- Wallet Adapter — pluggable module, existing Agent Guardian contracts; not part of
  the first slice.
- CI Security Gate — MCP-Security-Check stays a separate product and repo.

## What we claim / What we do NOT claim

**We claim:**
- a working deterministic policy engine with enforcement integration points that
  genuinely block before execution (demonstrated by its own test suite);
- a draft proof specification with a defined verification chain;
- an engineering vertical slice goal: one scenario, end to end.

**We do NOT claim:**
- that the proof spec is a standard (no external adoption, key discovery unsolved);
- that the on-chain layer is production-grade (no fuzzing, no Slither review);
- that demand is proven. Zero design partners have been signed. The next gate is
  3-5 paying design partners, not more code;
- that any hosted/SaaS feature exists.

## Immediate commercial direction (unchanged, from MCP-Security-Check strategy)

Paid CI setup, individual policy packages, MCP config audits. Hosted Team only after
3-5 paying design partners.
