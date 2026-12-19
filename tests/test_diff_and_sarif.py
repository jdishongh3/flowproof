import json
import tempfile
import unittest
from pathlib import Path

from flowproof.checker import verify_ecosystem
from flowproof.diff import diff_ecosystems
from flowproof.ingest import ingest_file
from flowproof.sarif import to_sarif_dict, write_sarif_file

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class TestDifferentialGateAndSarif(unittest.TestCase):
    def test_differential_pr_gate_catches_emergent_lethal_trifecta_from_single_tool(self) -> None:
        base = ingest_file(EXAMPLES / "pr_baseline_tools.json")
        cand = ingest_file(EXAMPLES / "pr_candidate_tools.json")

        d = diff_ecosystems(base, cand, horizon_k=6)
        self.assertEqual(d.baseline_report.critical_high_count, 0)
        self.assertEqual(d.pr_gate_verdict, "FAIL_REGRESSION")
        self.assertTrue(d.has_critical_or_high_regression)
        self.assertEqual(d.added_tools, ("web-research-mcp/fetch_external_webpage",))
        self.assertGreater(d.risk_delta, 0)
        new_invs = {p.invariant_id for p in d.new_attack_paths}
        self.assertIn("PHI1_LETHAL_TRIFECTA_EXFIL", new_invs)

    def test_sarif_210_export_contains_valid_rules_and_multiturn_thread_flows(self) -> None:
        eco = ingest_file(EXAMPLES / "enterprise_5server_mcp.json")
        rep = verify_ecosystem(eco, horizon_k=6)
        sarif = to_sarif_dict(rep, artifact_uri="examples/enterprise_5server_mcp.json")

        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "flowproof")
        self.assertGreaterEqual(len(run["tool"]["driver"]["rules"]), 6)
        self.assertEqual(len(run["results"]), len(rep.attack_paths))

        # Verify multi-turn Lethal Trifecta result has a 3-step threadFlow
        trifecta_res = next(r for r in run["results"] if r["ruleId"] == "PHI1_LETHAL_TRIFECTA_EXFIL")
        thread_locs = trifecta_res["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(len(thread_locs), 3)

        with tempfile.TemporaryDirectory() as tmpd:
            out = write_sarif_file(rep, Path(tmpd) / "out.sarif")
            loaded = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(loaded["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
