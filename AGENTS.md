# Guardrail — Agent Instructions

- Read `README.md`, policy examples, the default policy, and relevant tests before changing the policy engine, decorator, enforced MCP server, or audit trail.
- Preserve deterministic policy evaluation, fail-closed side-effect enforcement, human confirmation semantics, and audit-log integrity.
- Treat the advisory structural scan as a review aid, not a security audit. It checks Python only.
- Review dependency and object-state findings in context; do not mechanically move enforcement code to silence diagnostics.
- Do not add blanket allowlists or use `--update-allow` without a narrowly reviewed and documented exception.
