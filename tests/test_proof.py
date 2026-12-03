"""Tests for the proof package: signer, verifier, canonical forms, tamper detection.

The core property under test: a signed decision alone proves nothing about
execution. The package binds decision, action, policy, approvals and outcome,
and the verifier fails closed on every tampering path.
"""
import unittest

from proof.canonical import canonical_json, sha256_hex
from proof.signer import ProofSigner
from proof.verifier import ProofVerifier


def _sample_policy():
    return {
        "policyId": "team-treasury",
        "numeric_caps": {
            "wallet.transfer": {"amount": 100}
        },
        "blocked_tools": ["shell.execute"],
    }


def _sample_args():
    return {"to": "0xabc", "amount": 50}


def _make_signed_package():
    signer = ProofSigner()
    package = signer.build_decision_proof(
        agent_id="agent-001",
        executor_id="executor-a",
        tool="wallet.transfer",
        args=_sample_args(),
        policy=_sample_policy(),
        matched_rules=["numeric_cap"],
        decision="ALLOW",
        ttl_seconds=300,
    )
    return signer, package


class CanonicalTests(unittest.TestCase):
    def test_key_order_is_stable(self):
        self.assertEqual(canonical_json({"b": 1, "a": 2}), '{"a":2,"b":1}')

    def test_hash_depends_on_all_values(self):
        self.assertNotEqual(sha256_hex({"a": 1}), sha256_hex({"a": 2}))


class SignerTests(unittest.TestCase):
    def test_package_contains_required_bindings(self):
        _, package = _make_signed_package()
        self.assertEqual(package["specVersion"], "0.1")
        self.assertEqual(package["decision"], "ALLOW")
        self.assertIn("argsHash", package["action"])
        self.assertIn("policyVersionHash", package["policy"])
        self.assertIn("nonce", package)
        self.assertIn("signature", package)

    def test_execution_outcome_is_bound_into_signature(self):
        signer, package = _make_signed_package()
        before = package["signature"]
        package = signer.attach_execution_outcome(
            package, status="executed", result={"tx": "0xdeadbeef"}, tx_ref="arbitrum:0xdeadbeef"
        )
        self.assertEqual(package["execution"]["status"], "executed")
        self.assertEqual(package["execution"]["txRef"], "arbitrum:0xdeadbeef")
        self.assertNotEqual(before, package["signature"])

    def test_rejects_unknown_decision(self):
        signer = ProofSigner()
        with self.assertRaises(ValueError):
            signer.build_decision_proof(
                agent_id="a", executor_id="e", tool="t", args={},
                policy={}, matched_rules=[], decision="MAYBE",
            )

    def test_args_summary_redacts_sensitive_keys(self):
        from proof.signer import _summarize_args
        summary = _summarize_args({"amount": 5, "api_key": "hunter2"})
        self.assertIn("[REDACTED]", summary)
        self.assertNotIn("hunter2", summary)


class VerifierTests(unittest.TestCase):
    def test_happy_path_verifies(self):
        signer, package = _make_signed_package()
        package = signer.attach_execution_outcome(
            package, status="executed", result={"ok": True}
        )
        verifier = ProofVerifier()
        report = verifier.verify(
            package,
            presented_args=_sample_args(),
            presented_policy=_sample_policy(),
            executor_outcome=True,
        )
        self.assertTrue(report["verified"], report["checks"])

    def test_tampered_args_fails_closed(self):
        signer, package = _make_signed_package()
        verifier = ProofVerifier()
        report = verifier.verify(
            package,
            presented_args={"to": "0xabc", "amount": 9999},
            presented_policy=_sample_policy(),
            executor_outcome=True,
        )
        self.assertFalse(report["verified"])

    def test_tampered_policy_version_fails_closed(self):
        signer, package = _make_signed_package()
        other_policy = _sample_policy()
        other_policy["numeric_caps"]["wallet.transfer"]["amount"] = 100000
        verifier = ProofVerifier()
        report = verifier.verify(
            package,
            presented_args=_sample_args(),
            presented_policy=other_policy,
            executor_outcome=True,
        )
        self.assertFalse(report["verified"])

    def test_replay_detected(self):
        signer, package = _make_signed_package()
        verifier = ProofVerifier()
        first = verifier.verify(
            package,
            presented_args=_sample_args(),
            presented_policy=_sample_policy(),
            executor_outcome=True,
        )
        second = verifier.verify(
            package,
            presented_args=_sample_args(),
            presented_policy=_sample_policy(),
            executor_outcome=True,
        )
        self.assertTrue(first["verified"])
        self.assertFalse(second["verified"])

    def test_missing_fields_fail_closed(self):
        signer, package = _make_signed_package()
        del package["nonce"]
        verifier = ProofVerifier()
        report = verifier.verify(package)
        self.assertFalse(report["verified"])
        structure = [c for c in report["checks"] if c["check"] == "structure"][0]
        self.assertFalse(structure["ok"])

    def test_outcome_mismatch_fails_closed(self):
        signer, package = _make_signed_package()
        package = signer.attach_execution_outcome(
            package, status="not_executed", result=None
        )
        verifier = ProofVerifier()
        report = verifier.verify(
            package,
            presented_args=_sample_args(),
            presented_policy=_sample_policy(),
            executor_outcome=True,  # executor says it ran; proof says it did not
        )
        self.assertFalse(report["verified"])

    def test_expired_proof_fails_closed(self):
        signer, package = _make_signed_package()
        package["expiresAt"] = "2000-01-01T00:00:00Z"
        verifier = ProofVerifier()
        report = verifier.verify(
            package,
            presented_args=_sample_args(),
            presented_policy=_sample_policy(),
            executor_outcome=True,
        )
        self.assertFalse(report["verified"])


if __name__ == "__main__":
    unittest.main()