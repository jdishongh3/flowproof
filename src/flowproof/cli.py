"""
Command-Line Interface for `flowproof`.

Commands:
  check      Run Bounded Model Checking on any MCP / OpenAI / Anthropic / OpenAPI tool catalog
  remediate  Compute exact Minimum Hitting-Set controls, emit `mcp-lattice` policy & Proof Certificate
  diff       Differential PR security gate comparing baseline vs candidate tool ecosystems
  report     Generate self-contained interactive HTML/SVG Attack-Graph & Proof Certificate report
  demo       Run end-to-end verification + min-cut remediation + PR diff on bundled enterprise examples
  bench      Benchmark Kripke BMC + exact Branch-and-Bound Min-Cut solver latency
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
import time
from pathlib import Path
from typing import Any

from flowproof._io import atomic_write_text
from flowproof.checker import verify_ecosystem
from flowproof.diff import diff_ecosystems
from flowproof.ingest import ingest_file
from flowproof.remediate import synthesize_optimal_remediation
from flowproof.report import write_html_audit_report
from flowproof.sarif import write_sarif_file


def _examples_dir() -> Path:
    repo_examples = Path(__file__).resolve().parents[2] / "examples"
    if repo_examples.is_dir():
        return repo_examples
    return Path.cwd() / "examples"


def run_benchmark(iterations: int = 200) -> dict[str, Any]:
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
        raise ValueError("iterations must be an integer >= 1")
    eco = ingest_file(_examples_dir() / "enterprise_5server_mcp.json")
    bmc_us: list[float] = []
    remed_us: list[float] = []

    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        rep = verify_ecosystem(eco, horizon_k=6)
        t1 = time.perf_counter_ns()
        synthesize_optimal_remediation(eco, rep, horizon_k=6)
        t2 = time.perf_counter_ns()
        bmc_us.append((t1 - t0) / 1000.0)
        remed_us.append((t2 - t1) / 1000.0)

    bmc_us.sort()
    remed_us.sort()
    p95_idx = min(iterations - 1, max(0, math.ceil(iterations * 0.95) - 1))
    return {
        "ecosystem": eco.ecosystem_name,
        "tools": len(eco.tools),
        "iterations": iterations,
        "bmc_p50_us": round(statistics.median(bmc_us), 2),
        "bmc_p95_us": round(bmc_us[p95_idx], 2),
        "mincut_plus_proof_p50_us": round(statistics.median(remed_us), 2),
        "mincut_plus_proof_p95_us": round(remed_us[p95_idx], 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="flowproof",
        description="Bounded Model Checker, Attack-Path Synthesizer & Min-Cut Remediator for MCP / Agentic AI.",
    )
    sub = parser.add_subparsers(dest="command")

    p_check = sub.add_parser("check", help="Model-check a tool catalog for multi-turn security violations.")
    p_check.add_argument("manifest", help="Path to MCP, OpenAI, Anthropic, or OpenAPI JSON file.")
    p_check.add_argument("--horizon", type=int, default=6, help="Trajectory horizon k (default: 6).")
    p_check.add_argument("--sarif", help="Optional path to emit SARIF 2.1.0 report.")
    p_check.add_argument("--no-fail", action="store_true", help="Exit 0 even if CRITICAL/HIGH paths are found.")

    p_rem = sub.add_parser("remediate", help="Compute exact Min-Cut remediation + closed-loop proof certificate.")
    p_rem.add_argument("manifest", help="Path to tool catalog JSON file.")
    p_rem.add_argument("--horizon", type=int, default=6)
    p_rem.add_argument("--emit-policy", help="Write synthesized `mcp-lattice` JSON policy to this path.")
    p_rem.add_argument("--report", help="Write interactive HTML/SVG audit & proof report to this path.")

    p_diff = sub.add_parser("diff", help="Differential PR security gate comparing baseline vs candidate manifests.")
    p_diff.add_argument("baseline", help="Baseline tool catalog JSON.")
    p_diff.add_argument("candidate", help="Candidate (PR) tool catalog JSON.")
    p_diff.add_argument("--horizon", type=int, default=6)
    p_diff.add_argument("--no-fail", action="store_true", help="Exit 0 even on CRITICAL/HIGH regressions.")

    p_rep = sub.add_parser("report", help="Generate an interactive HTML/SVG Attack-Graph & Proof report.")
    p_rep.add_argument("manifest", help="Path to tool catalog JSON file.")
    p_rep.add_argument("--horizon", type=int, default=6)
    p_rep.add_argument("--output", required=True, help="Output HTML file path.")

    p_demo = sub.add_parser("demo", help="Run full 5-server enterprise audit, min-cut proof & PR diff demo.")
    p_demo.add_argument("--report", help="Optional output path for the interactive HTML/SVG report.")
    p_demo.add_argument("--sarif", help="Optional output path for SARIF 2.1.0.")

    p_bench = sub.add_parser("bench", help="Benchmark Bounded Model Checking + exact Min-Cut solver latency.")
    p_bench.add_argument("--iterations", type=int, default=200)

    args = parser.parse_args(argv)

    try:
        if args.command == "check":
            eco = ingest_file(Path(args.manifest))
            rep = verify_ecosystem(eco, horizon_k=args.horizon)
            if args.sarif:
                write_sarif_file(rep, Path(args.sarif), artifact_uri=Path(args.manifest).name)
            print(json.dumps(rep.to_dict(), indent=2, allow_nan=False))
            if rep.critical_high_count > 0 and not args.no_fail:
                return 2
            return 0

        if args.command == "remediate":
            eco = ingest_file(Path(args.manifest))
            base = verify_ecosystem(eco, horizon_k=args.horizon)
            plan = synthesize_optimal_remediation(eco, base, horizon_k=args.horizon)
            if args.emit_policy:
                atomic_write_text(
                    Path(args.emit_policy),
                    json.dumps(plan.synthesized_mcp_lattice_policy, indent=2, allow_nan=False) + "\n",
                )
            if args.report:
                write_html_audit_report(eco, base, plan, Path(args.report))
            print(json.dumps(plan.to_dict(), indent=2, allow_nan=False))
            return 0 if plan.proven_safe else 1

        if args.command == "diff":
            base_eco = ingest_file(Path(args.baseline))
            cand_eco = ingest_file(Path(args.candidate))
            d = diff_ecosystems(base_eco, cand_eco, horizon_k=args.horizon)
            print(json.dumps(d.to_dict(), indent=2, allow_nan=False))
            if d.has_critical_or_high_regression and not args.no_fail:
                return 2
            return 0

        if args.command == "report":
            eco = ingest_file(Path(args.manifest))
            base = verify_ecosystem(eco, horizon_k=args.horizon)
            plan = synthesize_optimal_remediation(eco, base, horizon_k=args.horizon)
            out = write_html_audit_report(eco, base, plan, Path(args.output))
            print(json.dumps({"report_written": str(out), "verdict": base.verdict, "proven_safe": plan.proven_safe}, indent=2, allow_nan=False))
            return 0

        if args.command in (None, "demo"):
            ex = _examples_dir()
            eco = ingest_file(ex / "enterprise_5server_mcp.json")
            base = verify_ecosystem(eco, horizon_k=6)
            plan = synthesize_optimal_remediation(eco, base, horizon_k=6)
            pr_diff = diff_ecosystems(
                ingest_file(ex / "pr_baseline_tools.json"),
                ingest_file(ex / "pr_candidate_tools.json"),
                horizon_k=6,
            )
            demo_report = args.report if args.command == "demo" else None
            demo_sarif = args.sarif if args.command == "demo" else None
            if demo_report:
                write_html_audit_report(eco, base, plan, Path(demo_report))
            if demo_sarif:
                write_sarif_file(base, Path(demo_sarif), artifact_uri="examples/enterprise_5server_mcp.json")
            print(
                json.dumps(
                    {
                        "repository": "https://github.com/jdishongh3/flowproof",
                        "enterprise_5server_audit": {
                            "total_tools": base.total_tools,
                            "total_servers": base.total_servers,
                            "states_explored": base.states_explored,
                            "baseline_critical_high_paths": base.critical_high_count,
                            "invariant_summary": base.invariant_summary,
                            "min_cut_controls_needed": len(plan.minimal_controls),
                            "minimal_controls": [c.control_id for c in plan.minimal_controls],
                            "post_remediation_verdict": plan.post_remediation_report.verdict,
                            "proven_safe": plan.proven_safe,
                            "proof_certificate_sha256": plan.proof_certificate_sha256,
                        },
                        "pr_differential_gate_demo": {
                            "added_tools": list(pr_diff.added_tools),
                            "new_attack_paths_introduced": len(pr_diff.new_attack_paths),
                            "risk_delta": pr_diff.risk_delta,
                            "pr_gate_verdict": pr_diff.pr_gate_verdict,
                        },
                    },
                    indent=2,
                )
            )
            return 0

        if args.command == "bench":
            print(json.dumps(run_benchmark(iterations=args.iterations), indent=2))
            return 0
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"flowproof error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
