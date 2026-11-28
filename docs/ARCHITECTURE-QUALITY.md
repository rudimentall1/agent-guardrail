# Architecture Quality Audit

**Status:** advisory pilot enabled for pushes to `main`, pull requests targeting `main`, and manual dispatch.  
**Workflow:** `.github/workflows/architecture-audit.yml`  
**Scope:** Python source projects.

## Toolchain

- `deslop-please` pinned to commit `cfabfb9ee417e150d5342e8ef0d6a0fe725cc9a0`;
- Rust `1.99.0` to build the CLI;
- `@sourcegraph/scip-python@0.6.8` to create the SCIP index.

These tools run only on ephemeral GitHub Actions runners. They are not added to application/runtime dependencies or lockfiles. The scanner reads source and writes indexes to its user cache; it does not rewrite project files.

## Diagnostics

The scanner reports module cycles, tangled dependency groups, object-field leaks, shallow module interfaces, wide directories, and long files. A diagnostic is a structural signal, not proof of a defect. Review the real dependency and ownership boundaries before changing code.

## Execution and reporting

The workflow uploads JSON diagnostics and indexer stderr as a 14-day Actions artifact.

- Exit `0`: no architectural findings.
- Exit `1`: findings were reported.
- Exit `2`: the scan could not complete because of a tool, indexer, or configuration error.

The scan step is advisory and does not block existing application CI. Installation/setup failures still fail this separate workflow. The step summary distinguishes findings from execution errors; an execution error must never be treated as a clean scan.

No allowlist is configured, and the workflow never runs `--update-allow`.

## Local execution

On Ubuntu 24.04 with Rust 1.99.0 and Node.js 22:

```bash
cargo install --git https://github.com/Bor4brn/deslop-please --rev cfabfb9ee417e150d5342e8ef0d6a0fe725cc9a0 --locked deslop-please
npm install --global --no-audit --no-fund @sourcegraph/scip-python@0.6.8
deslop-please --language python --json
```

Indexes are cached outside the repository. No source changes are made by the tool.

## Coverage limits

- Only Python code is scanned. MCP protocol behavior and external runtime integrations require separate tests.

This is not a security audit. It does not check authorization correctness, cryptography, dependency CVEs, secrets, or runtime behavior. It does not replace the repository's existing tests, threat-model review, dependency review, or live evidence requirements.

## Initial scan baseline — 2026-11-28

The first completed scan is [Architecture Audit run #46113425057](https://github.com/rudimentall1/agent-guardrail/actions/runs/46113425057) against source head `fdb74c285d915853cdd78cd807b11db1cc36ac16`. The analyzer returned exit code `1` with **6 diagnostics** (6 field-leak). This is a review baseline, not a list of confirmed defects.

The findings concern the `Policy` model fields: `aggregate_caps`, `argument_patterns`, `blocked_tools`, `confirmation_required_tools`, `domain_rules`, and `numeric_caps`. These may be deliberate read-only policy data; inspect callers and mutation paths before deciding whether they represent leaks. No module cycles or directory/file size findings were reported.

The JSON report and indexer stderr are available in [artifact 15250203494](https://github.com/rudimentall1/agent-guardrail/actions/runs/46113425057/artifacts/15250203494), retained for 14 days. No application source was changed and no diagnostic was suppressed. Keep this as a dated snapshot rather than a claim about later commits.

## Verification after CI runner update — 2026-11-28

The repository's existing Python test matrix initially failed on `ubuntu-latest` because GitHub's current Ubuntu 26.04 runner does not publish Python 3.9 in the setup-python manifest. The matrix was preserved and the jobs were pinned to Ubuntu 24.04. The corrected [CI run #46113735338](https://github.com/rudimentall1/agent-guardrail/actions/runs/46113735338) passed Python 3.9, 3.10, 3.11, 3.12, and package-build jobs.

The corrected [Architecture Audit run #46113735357](https://github.com/rudimentall1/agent-guardrail/actions/runs/46113735357) also completed successfully as a workflow job. The analyzer returned exit code `1` with the same **6 `field-leak` diagnostics** documented above. Its report artifact is [15250951545](https://github.com/rudimentall1/agent-guardrail/actions/runs/46113735357/artifacts/15250951545). The workflow's successful job status must not be interpreted as a zero-findings architecture result.
