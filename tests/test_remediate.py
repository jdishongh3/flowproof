import unittest
from pathlib import Path

from flowproof.checker import verify_ecosystem
from flowproof.ingest import ingest_file
from flowproof.remediate import synthesize_optimal_remediation

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class TestMinCutRemediationAndProof(unittest.TestCase):
    def test_exact_min_cut_severs_all_36_enterprise_paths_with_just_3_airlocks(self) -> None:
        eco = ingest_file(EXAMPLES / "enterprise_5server_mcp.json")
        base = verify_ecosystem(eco, horizon_k=6)
        self.assertEqual(base.critical_high_count, 36)

        plan = synthesize_optimal_remediation(eco, base, horizon_k=6)
        self.assertTrue(plan.proven_safe)
        self.assertEqual(plan.post_remediation_report.critical_high_count, 0)
        self.assertEqual(plan.post_remediation_report.verdict, "VERIFIED_SAFE")
        self.assertEqual(plan.paths_eliminated, 36)
        # Optimal exact hitting set: airlocking the 3 untrusted ingestion tools (cost 3.0)
        # beats gating all 6 downstream sinks (cost 8.1)!
        self.assertEqual(len(plan.minimal_controls), 3)
        self.assertEqual(
            {c.target_tool for c in plan.minimal_controls},
            {"read_github_issue", "read_inbound_email", "read_slack_channel"},
        )
        self.assertEqual(len(plan.proof_certificate_sha256), 64)

        # Synthesized policy adheres to mcp-lattice schema structure
        pol = plan.synthesized_mcp_lattice_policy
        self.assertIn("tools", pol)
        self.assertIn("budget", pol)
        self.assertIn("canary_policy", pol)
        self.assertIn("manifest_policy", pol)
        self.assertEqual(pol["tools"]["read_github_issue"]["endorses_integrity_to"], "AIRLOCKED")
        self.assertTrue(pol["tools"]["run_shell_command"]["requires_hitl_token"])

    def test_openapi_ecosystem_remediates_with_single_optimal_control(self) -> None:
        eco = ingest_file(EXAMPLES / "sample_openapi_tools.json")
        plan = synthesize_optimal_remediation(eco, horizon_k=6)
        self.assertGreaterEqual(plan.baseline_critical_high, 1)
        self.assertTrue(plan.proven_safe)
        self.assertEqual(len(plan.minimal_controls), 1)


if __name__ == "__main__":
    unittest.main()
