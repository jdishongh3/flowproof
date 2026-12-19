import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from flowproof.cli import main, run_benchmark

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class TestEndToEndCLI(unittest.TestCase):
    def test_cli_check_remediate_diff_and_html_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            tmp = Path(tmpd)
            sarif_out = tmp / "audit.sarif"
            pol_out = tmp / "hardened_policy.json"
            html_out = tmp / "audit.html"

            # 1. `check` returns exit code 2 on CRITICAL/HIGH violations and writes SARIF
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_check = main(
                    ["check", str(EXAMPLES / "enterprise_5server_mcp.json"), "--sarif", str(sarif_out)]
                )
            self.assertEqual(rc_check, 2)
            self.assertTrue(sarif_out.exists())

            # 2. `remediate` emits closed-loop verified safe policy + interactive HTML/SVG report
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_rem = main(
                    [
                        "remediate",
                        str(EXAMPLES / "enterprise_5server_mcp.json"),
                        "--emit-policy",
                        str(pol_out),
                        "--report",
                        str(html_out),
                    ]
                )
            self.assertEqual(rc_rem, 0)
            rem_data = json.loads(buf2.getvalue())
            self.assertTrue(rem_data["proven_safe"])
            self.assertTrue(pol_out.exists())
            html_txt = html_out.read_text(encoding="utf-8")
            self.assertIn('<svg id="attack-svg"', html_txt)
            self.assertIn("Closed-Loop Proof SHA-256", html_txt)

            # 3. `diff` exits 2 on PR Lethal Trifecta regression
            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc_diff = main(
                    [
                        "diff",
                        str(EXAMPLES / "pr_baseline_tools.json"),
                        str(EXAMPLES / "pr_candidate_tools.json"),
                    ]
                )
            self.assertEqual(rc_diff, 2)
            self.assertEqual(json.loads(buf3.getvalue())["pr_gate_verdict"], "FAIL_REGRESSION")

    def test_cli_demo_and_bench(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["demo"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["enterprise_5server_audit"]["proven_safe"])
        self.assertEqual(payload["pr_differential_gate_demo"]["pr_gate_verdict"], "FAIL_REGRESSION")

        b = run_benchmark(iterations=25)
        self.assertEqual(b["iterations"], 25)
        self.assertGreater(b["bmc_p50_us"], 0.0)


if __name__ == "__main__":
    unittest.main()
