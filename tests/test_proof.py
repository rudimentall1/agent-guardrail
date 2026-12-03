"""Characterization tests for the guardrail proof layer.

Two scopes, deliberately in one file per phase:

1. Keyring semantics (registration, rotation, revocation, JWKS, the
   issuer/approver purpose separation).
2. The two-phase proof chain end-to-end: auth before the action,
   approval for WARN, execution after, verified as one unit - plus the
   negative paths that must fail (forged nonce, issuer key signing an
   approval, revoked key, WARN with neither approval nor wua).

The integration tests run real enforced calls through
``enforcement.run_enforced`` with a real GuardrailEngine, real SQLite
audit log, and real Ed25519 signing - no mocks anywhere in the proof
path, because the thing being tested IS the cryptography and the
ordering, and mocking either would test nothing.
"""
import os
import tempfile
import unittest

from guardrail.core.models import ActionRequest
from guardrail.core.policy import Policy
from guardrail.engine import GuardrailEngine
from guardrail.enforcement import BlockedActionError, run_enforced
from guardrail.proof import (
    Keyring,
    ProofTokenError,
    action_hash,
    verify_chain,
)
from guardrail.proof.issuer import ProofIssuer
from guardrail.proof.keyring import KeyringError
from guardrail.proof.proof import (
    auth_token,
    execution_token,
    policy_fingerprint,
    sign_approval_with_private_key,
)
from guardrail.storage.audit import AuditLog
from guardrail.storage.rate_limiter import RateLimiter

TEST_POLICY = Policy.from_dict({
    "blocked_tools": ["nuke_everything"],
    "confirmation_required_tools": ["send_email"],
    "argument_patterns": [
        {"name": "dangerous_rm", "pattern": r'rm\s+-rf\s+/(?=\s|"|$)', "severity": "BLOCK", "message": "destructive"},
    ],
    "numeric_caps": {
        "wallet.transfer": {"field": "amount", "max_unknown_agent": 5, "max_known_agent": 1000},
    },
    "rate_limits": {"default": {"max_calls": 1000, "window_seconds": 60}},
})


def new_engine(tmpdir: str) -> GuardrailEngine:
    return GuardrailEngine(
        policy=TEST_POLICY,
        audit_log=AuditLog(os.path.join(tmpdir, "audit.db")),
        rate_limiter=RateLimiter(os.path.join(tmpdir, "ratelimit.db")),
    )


class TestKeyring(unittest.TestCase):
    def setUp(self):
        self.keyring = Keyring()
        self.private, self.public = self.keyring.register("k-2026-01", purpose="issuer")

    def test_register_returns_pem_pair(self):
        self.assertIn(b"BEGIN PRIVATE KEY", self.private)
        self.assertIn(b"BEGIN PUBLIC KEY", self.public)

    def test_duplicate_kid_rejected(self):
        with self.assertRaises(KeyringError):
            self.keyring.register("k-2026-01")

    def test_active_issuer_kid_is_newest(self):
        self.keyring.register("k-2026-02", purpose="issuer")
        self.assertEqual(self.keyring.active_issuer_kid(), "k-2026-02")

    def test_rotation_keeps_old_key_verifiable(self):
        # token issued under k-2026-01 must still verify after rotation
        old_pem = self.private
        token, nonce = auth_token(
            keyring=self.keyring, agent_id="a", tool_name="t",
            arguments={}, decision_value="ALLOW", policy=TEST_POLICY,
            request_id="r1",
        )
        self.keyring.rotate("k-2026-02")
        # the old token was signed under the OLD kid; verify_chain resolves
        # the kid from the header, so it still verifies.
        exec_token = execution_token(
            keyring=self.keyring, agent_id="a", tool_name="t", arguments={},
            request_id="r1", nonce=nonce, outcome="success",
            result={"ok": True}, executor_id="test-executor",
        )
        chain = verify_chain(token, exec_token, self.keyring)
        self.assertEqual(chain.outcome, "success")
        _ = old_pem  # documented intent: old key kept for reference

    def test_revoked_key_fails_verification(self):
        token, nonce = auth_token(
            keyring=self.keyring, agent_id="a", tool_name="t",
            arguments={}, decision_value="ALLOW", policy=TEST_POLICY,
            request_id="r1",
        )
        exec_token = execution_token(
            keyring=self.keyring, agent_id="a", tool_name="t", arguments={},
            request_id="r1", nonce=nonce, outcome="success",
            result={"ok": True}, executor_id="test-executor",
        )
        self.keyring.revoke("k-2026-01")
        with self.assertRaises(KeyringError):
            verify_chain(token, exec_token, self.keyring)

    def test_unknown_kid_rejected(self):
        with self.assertRaises(KeyringError):
            self.keyring.public_key_for("nonexistent")

    def test_purpose_separation_enforced(self):
        _, _ = self.keyring.register("appr-1", purpose="approver")
        with self.assertRaises(KeyringError):
            # an issuer key cannot serve as an approver
            self.keyring.public_key_for("k-2026-01", purpose="approver")
        with self.assertRaises(KeyringError):
            # an approver key cannot serve as an issuer
            self.keyring.public_key_for("appr-1", purpose="issuer")

    def test_jwks_excludes_revoked_and_carries_kid(self):
        self.keyring.register("k-2026-02", purpose="issuer")
        self.keyring.register("appr-1", purpose="approver")
        self.keyring.revoke("k-2026-01")
        jwks = self.keyring.public_jwks()
        kids = {k["kid"] for k in jwks["keys"]}
        self.assertEqual(kids, {"k-2026-02", "appr-1"})
        for k in jwks["keys"]:
            self.assertEqual(k["kty"], "OKP")
            self.assertEqual(k["crv"], "Ed25519")
            self.assertTrue(k["x"])

    def test_invalid_purpose_rejected(self):
        with self.assertRaises(KeyringError):
            self.keyring.register("k-bad", purpose="admin")


class TestProofTokens(unittest.TestCase):
    def setUp(self):
        self.keyring = Keyring()
        self.keyring.register("issuer-1", purpose="issuer")
        self.approver_private, _ = self.keyring.register("approver-1", purpose="approver")

    def _auth(self, **overrides):
        kwargs = dict(
            keyring=self.keyring, agent_id="agent-x", tool_name="wallet.transfer",
            arguments={"to": "0xabc", "amount": 4}, decision_value="ALLOW",
            policy=TEST_POLICY, request_id="req-1",
        )
        kwargs.update(overrides)
        return auth_token(**kwargs)

    def _exec(self, nonce, **overrides):
        kwargs = dict(
            keyring=self.keyring, agent_id="agent-x", tool_name="wallet.transfer",
            arguments={"to": "0xabc", "amount": 4}, request_id="req-1",
            nonce=nonce, outcome="success", result={"tx": "0xdeadbeef"},
            executor_id="test-executor",
        )
        kwargs.update(overrides)
        return execution_token(**kwargs)

    def test_full_chain_verifies(self):
        auth, nonce = self._auth()
        chain = verify_chain(auth, self._exec(nonce), self.keyring)
        self.assertEqual(chain.agent_id, "agent-x")
        self.assertEqual(chain.tool_name, "wallet.transfer")
        self.assertEqual(chain.decision, "ALLOW")
        self.assertEqual(chain.outcome, "success")
        self.assertFalse(chain.human_approved)
        self.assertTrue(chain.action_hash.startswith("sha256:"))
        self.assertTrue(chain.policy_ref.startswith("sha256:"))

    def test_action_hash_is_key_order_insensitive(self):
        h1 = action_hash("a", "t", {"x": 1, "y": 2})
        h2 = action_hash("a", "t", {"y": 2, "x": 1})
        self.assertEqual(h1, h2)

    def test_action_hash_changes_with_arguments(self):
        h1 = action_hash("a", "t", {"x": 1})
        h2 = action_hash("a", "t", {"x": 2})
        self.assertNotEqual(h1, h2)

    def test_execution_for_different_action_fails(self):
        auth, nonce = self._auth()
        other = self._exec(nonce, arguments={"to": "0xabc", "amount": 9999})
        with self.assertRaises(ProofTokenError):
            verify_chain(auth, other, self.keyring)

    def test_execution_with_different_nonce_fails(self):
        auth, _ = self._auth()
        with self.assertRaises(ProofTokenError):
            verify_chain(auth, self._exec("not-the-nonce"), self.keyring)

    def test_approval_signed_by_issuer_key_rejected(self):
        # forge: sign an approval with the ISSUER's private key and try
        # to pass it as human sign-off. The verifier must reject it.
        auth, nonce = self._auth(decision_value="WARN")
        forged_approval = sign_approval_with_private_key(
            nonce=nonce, approver_id="fake-human", request_id="req-1",
            action_hash_value=action_hash("agent-x", "wallet.transfer",
                                          {"to": "0xabc", "amount": 4}),
            private_key_pem=self.keyring.private_key_for("issuer-1"),
            approver_kid="issuer-1",
        )
        exec_token = self._exec(nonce, approval_token_value=forged_approval)
        with self.assertRaises(KeyringError):
            verify_chain(auth, exec_token, self.keyring)

    def test_approval_by_approver_key_verifies(self):
        auth, nonce = self._auth(decision_value="WARN")
        ah = action_hash("agent-x", "wallet.transfer", {"to": "0xabc", "amount": 4})
        approval = sign_approval_with_private_key(
            nonce=nonce, approver_id="human-1", request_id="req-1",
            action_hash_value=ah, private_key_pem=self.approver_private,
            approver_kid="approver-1",
        )
        exec_token = self._exec(nonce, approval_token_value=approval)
        chain = verify_chain(auth, exec_token, self.keyring)
        self.assertTrue(chain.human_approved)
        self.assertEqual(chain.approver_id, "human-1")

    def test_approval_for_other_action_fails(self):
        auth, nonce = self._auth(decision_value="WARN")
        ah_other = action_hash("agent-x", "wallet.transfer", {"to": "0xabc", "amount": 999})
        approval = sign_approval_with_private_key(
            nonce=nonce, approver_id="human-1", request_id="req-1",
            action_hash_value=ah_other, private_key_pem=self.approver_private,
            approver_kid="approver-1",
        )
        exec_token = self._exec(nonce, approval_token_value=approval)
        with self.assertRaises(ProofTokenError):
            verify_chain(auth, exec_token, self.keyring)

    def test_warn_without_approval_or_wua_fails(self):
        auth, nonce = self._auth(decision_value="WARN")
        with self.assertRaises(ProofTokenError):
            verify_chain(auth, self._exec(nonce), self.keyring)

    def test_warn_with_wua_verifies_as_unapproved(self):
        auth, nonce = self._auth(decision_value="WARN")
        exec_token = self._exec(nonce, warn_unapproved=True)
        chain = verify_chain(auth, exec_token, self.keyring)
        self.assertFalse(chain.human_approved)
        self.assertEqual(chain.decision, "WARN")

    def test_wua_and_approval_mutually_exclusive(self):
        auth, nonce = self._auth(decision_value="WARN")
        ah = action_hash("agent-x", "wallet.transfer", {"to": "0xabc", "amount": 4})
        approval = sign_approval_with_private_key(
            nonce=nonce, approver_id="human-1", request_id="req-1",
            action_hash_value=ah, private_key_pem=self.approver_private,
            approver_kid="approver-1",
        )
        with self.assertRaises(ProofTokenError):
            self._exec(nonce, approval_token_value=approval, warn_unapproved=True)

    def test_invalid_outcome_rejected_at_issue_time(self):
        _, nonce = self._auth()
        with self.assertRaises(ProofTokenError):
            self._exec(nonce, outcome="maybe")

    def test_policy_fingerprint_tracks_policy_changes(self):
        f1 = policy_fingerprint(TEST_POLICY)
        changed = Policy.from_dict({
            "blocked_tools": ["nuke_everything", "nuke_more"],
        })
        f2 = policy_fingerprint(changed)
        self.assertNotEqual(f1, f2)

    def test_tampered_execution_fails(self):
        auth, nonce = self._auth()
        token = self._exec(nonce)
        # tamper with the payload (flip a character in the middle)
        parts = token.split(".")
        payload = parts[1]
        flipped = payload[:-2] + ("AA" if not payload.endswith("AA") else "BB")
        with self.assertRaises(ProofTokenError):
            verify_chain(auth, parts[0] + "." + flipped + "." + parts[2], self.keyring)


class TestEnforcedWithProofs(unittest.TestCase):
    """The integration scope: real enforced calls, real signing, real
    verification - the whole two-phase chain, end to end."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.keyring = Keyring()
        self.keyring.register("issuer-1", purpose="issuer")
        self.approver_private, _ = self.keyring.register("approver-1", purpose="approver")
        self.engine = new_engine(self._tmp.name)
        self.issuer = ProofIssuer.from_engine(
            self.engine, self.keyring, issuer_id="test-issuer",
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_allow_chain_produces_verifiable_proof(self):
        request = ActionRequest(agent_id="agent-a", tool_name="read_file",
                                arguments={"path": "/tmp/x"})
        result = run_enforced(
            self.engine, request,
            executor=lambda _r: {"read": True},
            proof_issuer=self.issuer,
        )
        self.assertIsNotNone(result.proof)
        self.assertIsNotNone(result.proof.execution_token)
        chain = verify_chain(result.proof.auth_token, result.proof.execution_token, self.keyring)
        self.assertEqual(chain.decision, "ALLOW")
        self.assertEqual(chain.outcome, "success")

    def test_block_attaches_denial_evidence(self):
        request = ActionRequest(agent_id="agent-a", tool_name="nuke_everything")
        ran = {"no": True}
        with self.assertRaises(BlockedActionError) as ctx:
            run_enforced(
                self.engine, request,
                executor=lambda _r: ran.update(no=False) or True,
                proof_issuer=self.issuer,
            )
        # executor never ran
        self.assertTrue(ran["no"])
        proof = ctx.exception.proof
        self.assertIsNotNone(proof)
        # denial evidence: auth token with dec=BLOCK; decode it to check
        import jwt as pyjwt
        claims = pyjwt.decode(proof.auth_token, options={"verify_signature": False})
        self.assertEqual(claims["dec"], "BLOCK")

    def test_warn_with_approval_collector_full_chain(self):
        issuer = ProofIssuer.from_engine(
            self.engine, self.keyring, issuer_id="test-issuer",
            collect_approval_fn=lambda request, decision, nonce, ah:
                sign_approval_with_private_key(
                    nonce=nonce, approver_id="human-1",
                    request_id=decision.request_id, action_hash_value=ah,
                    private_key_pem=self.approver_private, approver_kid="approver-1",
                ),
        )
        request = ActionRequest(agent_id="agent-a", tool_name="send_email",
                                arguments={"to": "x@y.z"})
        result = run_enforced(
            self.engine, request,
            executor=lambda _r: {"sent": True},
            on_warn=lambda _d: True,  # human clicks approve in the UI
            proof_issuer=issuer,
        )
        chain = verify_chain(result.proof.auth_token, result.proof.execution_token, self.keyring)
        self.assertTrue(chain.human_approved)
        self.assertEqual(chain.approver_id, "human-1")
        self.assertEqual(chain.decision, "WARN")

    def test_warn_rejected_by_human_produces_no_execution_token(self):
        request = ActionRequest(agent_id="agent-a", tool_name="send_email",
                                arguments={"to": "x@y.z"})
        with self.assertRaises(BlockedActionError):
            run_enforced(
                self.engine, request,
                executor=lambda _r: {"sent": True},
                on_warn=lambda _d: False,  # human clicks reject
                proof_issuer=self.issuer,
            )

    def test_warn_without_collector_fails_closed(self):
        request = ActionRequest(agent_id="agent-a", tool_name="send_email",
                                arguments={"to": "x@y.z"})
        # on_warn=None -> WARN proceeds (existing default) -> attach_approval
        # fires with no collector and allow_unapproved_warn=False
        with self.assertRaises(ProofTokenError):
            run_enforced(
                self.engine, request,
                executor=lambda _r: {"sent": True},
                proof_issuer=self.issuer,
            )

    def test_executor_error_records_error_outcome(self):
        request = ActionRequest(agent_id="agent-a", tool_name="read_file",
                                arguments={"path": "/tmp/x"})
        def failing_executor(_r):
            raise RuntimeError("backend down")
        with self.assertRaises(RuntimeError):
            run_enforced(self.engine, request, executor=failing_executor,
                         proof_issuer=self.issuer)
        # the audit row records the error honestly
        history = self.engine.history_for_agent("agent-a")
        self.assertEqual(history[0]["outcome"], "error")

    def test_no_proof_issuer_leaves_behavior_unchanged(self):
        # Characterization: without proof_issuer, results carry no proof
        # and everything else behaves exactly as before this feature.
        request = ActionRequest(agent_id="agent-a", tool_name="read_file",
                                arguments={"path": "/tmp/x"})
        result = run_enforced(self.engine, request, executor=lambda _r: 42)
        self.assertIsNone(result.proof)
        self.assertEqual(result.result, 42)


if __name__ == "__main__":
    unittest.main()