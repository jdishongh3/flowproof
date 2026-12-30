import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from flowproof.checker import verify_ecosystem
from flowproof.cli import main, run_benchmark
from flowproof.ingest import ingest_dict
from flowproof.remediate import synthesize_optimal_remediation
from flowproof.report import render_html_audit_report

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

    def test_cli_error_handling_bench_edge_cases_and_collision_html_report(self) -> None:
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_missing = main(["check", "/nonexistent/does_not_exist_flowproof.json"])
        self.assertEqual(rc_missing, 1)
        self.assertIn("flowproof error:", err_buf.getvalue())

        err_buf2 = io.StringIO()
        with redirect_stderr(err_buf2):
            rc_bad_bench = main(["bench", "--iterations", "0"])
        self.assertEqual(rc_bad_bench, 1)

        b1 = run_benchmark(iterations=1)
        self.assertEqual(b1["iterations"], 1)

        # Colliding tools across two servers render distinct SVG positions & quarantined shields
        eco_col = ingest_dict(
            {
                "ecosystem": "collision-html",
                "servers": {
                    "srv-a": [{"name": "lookup", "description": "Read external email", "inputSchema": {"type": "object"}}],
                    "srv-b": [{"name": "lookup", "description": "Read external email", "inputSchema": {"type": "object"}}],
                },
            }
        )
        rep = verify_ecosystem(eco_col, horizon_k=4)
        plan = synthesize_optimal_remediation(eco_col, rep, horizon_k=4)
        html_out = render_html_audit_report(eco_col, rep, plan)
        self.assertEqual(html_out.count('data-tool="lookup"'), 2)
        self.assertIn("QUARANTINE", html_out)

        # Verify browser studio escapes untrusted manifest strings before .innerHTML insertion
        studio_html = (EXAMPLES.parent / "docs" / "studio.html").read_text(encoding="utf-8")
        self.assertIn("function escHtml(", studio_html)
        self.assertIn("${escHtml(t.name)}", studio_html)
        self.assertIn("${escHtml(t.server)}", studio_html)

    def test_cli_report_command_atomic_writes_safe_colors_and_bool_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            tmp = Path(tmpd)
            out_html = tmp / "nested" / "safe_report.html"
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc_rep = main(
                    ["report", str(EXAMPLES / "pr_baseline_tools.json"), "--output", str(out_html)]
                )
            self.assertEqual(rc_rep, 0)
            self.assertTrue(out_html.exists())
            # No leftover .tmp files from atomic writes
            self.assertEqual(list(out_html.parent.glob("*.tmp")), [])
            html_txt = out_html.read_text(encoding="utf-8")
            self.assertIn('id="kpi-verdict" class="v" style="font-size:1.1rem;color:var(--ok)">VERIFIED_SAFE', html_txt)

            # Invalid --horizon 0 exits cleanly with code 1
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_h0 = main(["check", str(EXAMPLES / "pr_baseline_tools.json"), "--horizon", "0"])
            self.assertEqual(rc_h0, 1)
            self.assertIn("horizon_k", err_buf.getvalue())

        with self.assertRaises(ValueError):
            run_benchmark(iterations=True)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
