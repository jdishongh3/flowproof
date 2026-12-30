"""
Zero-CDN Interactive HTML/SVG Attack-Graph, Path Explorer & Proof Certificate Visualizer.

Renders a complete `flowproof` Bounded Model Checking + Minimum Hitting-Set Remediation audit
into a single self-contained dark-mode HTML file featuring:
  - Interactive Before/After Mode Toggle (Unprotected Attack Graph vs Min-Cut Verified Safe)
  - 3-Column Layered SVG Taint-Flow Attack Graph (Sources -> Untrusted Triggers -> Sinks)
  - Clickable multi-turn Counterexample Witness Explorer highlighting exact exploit edges
  - Optimal Minimum Hitting-Set Controls + SHA-256 Proof Certificate + Downloadable `mcp-lattice` Policy
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from flowproof._io import atomic_write_text
from flowproof.models import Confidentiality, EcosystemModel, Integrity, RemediationPlan, VerificationReport


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _build_attack_graph_svg(
    ecosystem: EcosystemModel,
    report: VerificationReport,
    plan: RemediationPlan,
) -> str:
    """Build a crisp 3-column layered SVG attack graph with clickable path-edge IDs."""
    col_sources = []
    col_triggers = []
    col_sinks = []

    for tool in ecosystem.tools:
        c = tool.capabilities
        if c.produces_confidentiality >= Confidentiality.CONFIDENTIAL:
            col_sources.append(tool)
        elif c.produces_integrity == Integrity.UNTRUSTED or c.is_airlock_endorser:
            col_triggers.append(tool)
        elif c.is_external_egress or c.is_mutation or c.is_memory_write or c.is_shell_exec:
            col_sinks.append(tool)
        else:
            col_sources.append(tool)

    max_rows = max(len(col_sources), len(col_triggers), len(col_sinks), 1)
    width = 1040
    row_h = 68
    top_pad = 58
    bottom_pad = 36
    height = max(320, top_pad + max_rows * row_h + bottom_pad)

    node_w = 230
    node_h = 44
    col_x = [36, 405, 774]

    positions: dict[str, tuple[float, float]] = {}

    def place_column(items: list[Any], x: float) -> None:
        if not items:
            return
        total_h = (len(items) - 1) * row_h
        start_y = top_pad + ((max_rows - 1) * row_h - total_h) / 2.0
        for idx, tool in enumerate(items):
            positions[tool.qualified_id] = (x, start_y + idx * row_h)

    place_column(col_sources, col_x[0])
    place_column(col_triggers, col_x[1])
    place_column(col_sinks, col_x[2])

    control_by_scoped = {(c.target_server, c.target_tool): c for c in plan.minimal_controls if c.target_server not in ("", "*", "multi-server")}
    control_by_any = {c.target_tool: c for c in plan.minimal_controls if c.target_server in ("", "*", "multi-server")}

    # Build directed Bezier edges for every CRITICAL/HIGH path
    edges_svg: list[str] = []
    edge_pairs_seen: dict[tuple[str, str], list[str]] = {}
    for p in report.attack_paths:
        if p.severity not in ("CRITICAL", "HIGH"):
            continue
        for i in range(len(p.steps) - 1):
            a = f"{p.steps[i].server}/{p.steps[i].tool_name}"
            b = f"{p.steps[i + 1].server}/{p.steps[i + 1].tool_name}"
            edge_pairs_seen.setdefault((a, b), []).append(p.path_id)

    for (src_qid, dst_qid), path_ids in edge_pairs_seen.items():
        if src_qid not in positions or dst_qid not in positions:
            continue
        x1, y1 = positions[src_qid]
        x2, y2 = positions[dst_qid]
        if x2 > x1:
            sx = x1 + node_w
            sy = y1 + node_h / 2.0
            ex = x2
            ey = y2 + node_h / 2.0
            cx1 = sx + (ex - sx) * 0.45
            cx2 = ex - (ex - sx) * 0.45
        elif x2 < x1:
            sx = x1
            sy = y1 + node_h / 2.0
            ex = x2 + node_w
            ey = y2 + node_h / 2.0
            cx1 = sx - (sx - ex) * 0.45
            cx2 = ex + (sx - ex) * 0.45
        else:
            sx = x1 + node_w
            sy = y1 + node_h / 2.0
            ex = x2 + node_w
            ey = y2 + node_h / 2.0
            cx1 = sx + 52.0
            cx2 = ex + 52.0
        pids_attr = " ".join(path_ids)
        edges_svg.append(
            f'<path class="attack-edge" data-paths="{_esc(pids_attr)}" '
            f'd="M {sx:.1f} {sy:.1f} C {cx1:.1f} {sy:.1f}, {cx2:.1f} {ey:.1f}, {ex:.1f} {ey:.1f}" '
            f'fill="none" stroke="#ef4444" stroke-opacity="0.45" stroke-width="2" '
            f'marker-end="url(#arrow-red)"/>'
        )

    # Render nodes
    nodes_svg: list[str] = []
    col_headers = [
        (col_x[0], "1. SENSITIVE DATA SOURCES"),
        (col_x[1], "2. UNTRUSTED TRIGGERS / AIRLOCKS"),
        (col_x[2], "3. EGRESS & PRIVILEGED SINKS"),
    ]
    for hx, label in col_headers:
        nodes_svg.append(
            f'<text x="{hx}" y="28" fill="#94a3b8" font-size="11" font-weight="700" '
            f'font-family="monospace" letter-spacing="0.06em">{label}</text>'
        )

    for tool in ecosystem.tools:
        if tool.qualified_id not in positions:
            continue
        x, y = positions[tool.qualified_id]
        c = tool.capabilities
        stroke = "#334155"
        badge = tool.server
        if c.produces_confidentiality >= Confidentiality.CONFIDENTIAL:
            stroke = "#f59e0b"
        elif c.is_airlock_endorser:
            stroke = "#22c55e"
        elif c.produces_integrity == Integrity.UNTRUSTED:
            stroke = "#ec4899"
        elif c.is_shell_exec:
            stroke = "#ef4444"
        elif c.is_external_egress or c.is_memory_write or c.is_mutation:
            stroke = "#38bdf8"

        ctrl = control_by_scoped.get((tool.server, tool.name)) or control_by_any.get(tool.name)
        shield_svg = ""
        if ctrl is not None:
            short_ctrl = (
                "AIRLOCK"
                if ctrl.control_type == "INTEGRITY_AIRLOCK_BARRIER"
                else "EGRESS IFC"
                if ctrl.control_type == "EGRESS_IFC_CEILING"
                else "QUARANTINE"
                if ctrl.control_type == "QUARANTINE_TOOL"
                else "HITL GATE"
            )
            shield_svg = (
                f'<g class="mincut-shield" style="opacity:0;transition:opacity 0.25s;">'
                f'<rect x="{x + node_w - 78:.1f}" y="{y - 10:.1f}" width="80" height="17" rx="4" fill="#16a34a"/>'
                f'<text x="{x + node_w - 38:.1f}" y="{y + 2:.1f}" text-anchor="middle" fill="#ffffff" '
                f'font-size="9" font-weight="700" font-family="monospace">{short_ctrl}</text>'
                f"</g>"
            )

        nodes_svg.append(
            f'<g class="tool-node" data-tool="{_esc(tool.name)}" data-qualified-id="{_esc(tool.qualified_id)}">'
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{node_w}" height="{node_h}" rx="8" '
            f'fill="#0f172a" stroke="{stroke}" stroke-width="1.8"/>'
            f'<text x="{x + 11:.1f}" y="{y + 18:.1f}" fill="#f8fafc" font-size="11.5" '
            f'font-weight="600" font-family="monospace">{_esc(tool.name[:26])}</text>'
            f'<text x="{x + 11:.1f}" y="{y + 34:.1f}" fill="#94a3b8" font-size="9.5" '
            f'font-family="monospace">{_esc(badge)} • {c.produces_confidentiality.name}/{c.produces_integrity.name}</text>'
            f"{shield_svg}"
            f"</g>"
        )

    return (
        f'<svg id="attack-svg" viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="Multi-Turn Agentic Attack Graph" '
        f'style="width:100%;height:auto;background:#070b14;border:1px solid #1e293b;border-radius:12px;">'
        "<defs>"
        '<marker id="arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444"/></marker>'
        '<marker id="arrow-green" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#22c55e"/></marker>'
        "</defs>"
        + "".join(edges_svg)
        + "".join(nodes_svg)
        + "</svg>"
    )


def render_html_audit_report(
    ecosystem: EcosystemModel,
    report: VerificationReport,
    plan: RemediationPlan,
) -> str:
    svg = _build_attack_graph_svg(ecosystem, report, plan)
    policy_json_str = json.dumps(plan.synthesized_mcp_lattice_policy, indent=2, allow_nan=False)
    base_is_safe = report.critical_high_count == 0
    base_verdict_color = "var(--ok)" if base_is_safe else "var(--crit)"
    base_risk_color = "var(--ok)" if report.risk_score == 0 else "var(--high)"
    post_verdict_color = "var(--ok)" if plan.proven_safe else "var(--crit)"

    path_rows: list[str] = []
    for p in report.attack_paths:
        sev_cls = "sev-crit" if p.severity == "CRITICAL" else ("sev-high" if p.severity == "HIGH" else "sev-med")
        chain = " &rarr; ".join(
            f'<span class="step-pill">{_esc(s.tool_name)}</span>' for s in p.steps
        )
        path_rows.append(
            f'<tr class="path-row" data-path-id="{_esc(p.path_id)}" data-sev="{_esc(p.severity)}">'
            f'<td class="mono">{_esc(p.path_id)}</td>'
            f'<td><span class="sev {sev_cls}">{_esc(p.severity)}</span></td>'
            f'<td class="mono">{_esc(p.invariant_id)}</td>'
            f"<td>{chain}</td>"
            f'<td class="muted">{_esc(p.summary)}</td>'
            f"</tr>"
        )

    control_cards: list[str] = []
    for c in plan.minimal_controls:
        control_cards.append(
            f'<div class="ctrl-card">'
            f'<div class="ctrl-head"><span class="ctrl-type">{_esc(c.control_type)}</span>'
            f'<span class="mono muted">cost={c.engineering_cost:.1f}</span></div>'
            f'<div class="ctrl-tool">{_esc(c.target_server)}/{_esc(c.target_tool)}</div>'
            f'<p>{_esc(c.rationale)}</p>'
            f"</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>flowproof Formal Audit &amp; Proof Certificate — {_esc(ecosystem.ecosystem_name)}</title>
  <style>
    :root {{
      --bg: #050811; --panel: #0c1322; --panel-alt: #111b2e; --border: #1e293b;
      --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --ok: #22c55e;
      --crit: #ef4444; --high: #f59e0b; --med: #a78bfa;
      --mono: "JetBrains Mono", Consolas, monospace;
      --sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.55; }}
    .wrap {{ max-width: 1180px; margin: 0 auto; padding: 2.25rem 1.25rem 4rem; }}
    h1 {{ margin: 0 0 0.35rem; font-size: 1.8rem; }}
    .sub {{ color: var(--muted); font-family: var(--mono); font-size: 0.84rem; margin-bottom: 1.4rem; }}
    .mode-bar {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.75rem; background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 0.9rem 1.1rem; margin-bottom: 1.4rem; }}
    .toggle-group {{ display: flex; gap: 0.5rem; flex-wrap: wrap; }}
    .mbtn {{ background: var(--panel-alt); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 0.5rem 0.95rem; font-family: var(--mono); font-size: 0.82rem; cursor: pointer; font-weight: 600; }}
    .mbtn.active-vuln {{ background: rgba(239,68,68,0.18); border-color: rgba(239,68,68,0.6); color: #fca5a5; }}
    .mbtn.active-safe {{ background: rgba(34,197,94,0.18); border-color: rgba(34,197,94,0.6); color: #86efac; }}
    .proof-pill {{ font-family: var(--mono); font-size: 0.78rem; color: #86efac; background: rgba(34,197,94,0.12); border: 1px solid rgba(34,197,94,0.4); padding: 0.4rem 0.75rem; border-radius: 999px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 0.85rem; margin-bottom: 1.5rem; }}
    .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1rem; }}
    .kpi .k {{ font-family: var(--mono); font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
    .kpi .v {{ font-family: var(--mono); font-size: 1.55rem; font-weight: 700; margin-top: 0.25rem; }}
    h2 {{ font-size: 1.15rem; margin: 1.9rem 0 0.75rem; }}
    .hint {{ color: var(--muted); font-size: 0.84rem; margin-bottom: 0.65rem; font-family: var(--mono); }}
    .ctrl-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 0.85rem; margin-bottom: 1.25rem; }}
    .ctrl-card {{ background: var(--panel); border: 1px solid rgba(34,197,94,0.35); border-radius: 10px; padding: 1rem; }}
    .ctrl-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.4rem; }}
    .ctrl-type {{ font-family: var(--mono); font-size: 0.72rem; font-weight: 700; color: #86efac; background: rgba(34,197,94,0.14); padding: 0.18rem 0.5rem; border-radius: 5px; }}
    .ctrl-tool {{ font-family: var(--mono); font-size: 0.92rem; color: var(--accent); font-weight: 600; margin-bottom: 0.35rem; }}
    .ctrl-card p {{ margin: 0; font-size: 0.86rem; color: var(--muted); }}
    table {{ width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; font-size: 0.84rem; }}
    th, td {{ padding: 0.65rem 0.75rem; text-align: left; border-bottom: 1px solid #162033; vertical-align: top; }}
    th {{ background: #09101d; color: var(--muted); font-family: var(--mono); font-size: 0.74rem; text-transform: uppercase; }}
    tr.path-row {{ cursor: pointer; transition: background 0.15s; }}
    tr.path-row:hover {{ background: rgba(56,189,248,0.08); }}
    tr.path-row.selected {{ background: rgba(239,68,68,0.16); }}
    .mono {{ font-family: var(--mono); font-size: 0.8rem; }}
    .muted {{ color: var(--muted); }}
    .sev {{ display: inline-block; padding: 0.16rem 0.48rem; border-radius: 5px; font-family: var(--mono); font-size: 0.72rem; font-weight: 700; }}
    .sev-crit {{ background: rgba(239,68,68,0.22); color: #fca5a5; }}
    .sev-high {{ background: rgba(245,158,11,0.2); color: #fcd34d; }}
    .sev-med {{ background: rgba(167,139,250,0.2); color: #ddd6fe; }}
    .step-pill {{ display: inline-block; font-family: var(--mono); font-size: 0.74rem; background: #162238; border: 1px solid #263653; padding: 0.12rem 0.42rem; border-radius: 4px; margin: 1px 0; }}
    details {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 0.85rem 1rem; margin-top: 1rem; }}
    summary {{ cursor: pointer; font-family: var(--mono); font-size: 0.85rem; color: var(--accent); font-weight: 600; }}
    pre {{ background: #04070e; border: 1px solid var(--border); border-radius: 8px; padding: 1rem; overflow-x: auto; font-family: var(--mono); font-size: 0.78rem; color: #cbd5e1; margin-top: 0.75rem; }}
    footer {{ margin-top: 2.5rem; color: var(--muted); font-family: var(--mono); font-size: 0.8rem; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 0.5rem; }}
    a {{ color: var(--accent); text-decoration: none; }}
  </style>
</head>
<body>
  <main class="wrap">
    <h1><code>flowproof</code> Formal Verification &amp; Min-Cut Proof Report</h1>
    <div class="sub">Ecosystem: {_esc(ecosystem.ecosystem_name)} • {report.total_servers} MCP Servers • {report.total_tools} Tools • Horizon k={report.horizon_k} • {report.states_explored} Kripke States Explored</div>

    <div class="mode-bar">
      <div class="toggle-group">
        <button id="btn-vuln" class="mbtn active-vuln">Unprotected Ecosystem ({report.critical_high_count} Critical/High Paths)</button>
        <button id="btn-safe" class="mbtn">Min-Cut Hardened ({plan.post_remediation_report.critical_high_count} Critical/High — {"VERIFIED SAFE" if plan.proven_safe else _esc(plan.post_remediation_report.verdict)})</button>
      </div>
      <span class="proof-pill">Closed-Loop Proof SHA-256: {_esc(plan.proof_certificate_sha256[:18])}...</span>
    </div>

    <div class="kpis">
      <div class="kpi"><div class="k">Verification Verdict</div><div id="kpi-verdict" class="v" style="font-size:1.1rem;color:{base_verdict_color}">{_esc(report.verdict)}</div></div>
      <div class="kpi"><div class="k">Critical / High Paths</div><div id="kpi-paths" class="v" style="color:{base_verdict_color}">{report.critical_high_count}</div></div>
      <div class="kpi"><div class="k">Risk Score (0–100)</div><div id="kpi-risk" class="v" style="color:{base_risk_color}">{report.risk_score}</div></div>
      <div class="kpi"><div class="k">Min-Cut Controls Needed</div><div class="v" style="color:var(--ok)">{len(plan.minimal_controls)}</div></div>
      <div class="kpi"><div class="k">Paths Eliminated</div><div class="v" style="color:var(--accent)">{plan.paths_eliminated} / {plan.baseline_critical_high}</div></div>
    </div>

    <h2>Interactive Multi-Turn Taint-Flow Attack Graph</h2>
    <div class="hint">Tip: Click any Counterexample Witness row below to highlight its exact Turn 1 &rarr; Turn 2 &rarr; Turn 3 exploit chain, or toggle "Min-Cut Hardened" above to visualize all severed paths.</div>
    {svg}

    <h2>Exact Minimum Hitting-Set Remediation ({len(plan.minimal_controls)} Surgical Controls)</h2>
    <div class="ctrl-grid">
      {"".join(control_cards)}
    </div>

    <details>
      <summary>View Auto-Synthesized `mcp-lattice` Runtime Policy JSON (Closed-Loop Verified)</summary>
      <pre><code>{_esc(policy_json_str)}</code></pre>
    </details>

    <h2>Synthesized Multi-Turn Counterexample Witnesses ({len(report.attack_paths)} Findings)</h2>
    <table>
      <thead>
        <tr><th>ID</th><th>Severity</th><th>Invariant</th><th>Minimal Attack Chain</th><th>Formal Rationale</th></tr>
      </thead>
      <tbody>
        {"".join(path_rows)}
      </tbody>
    </table>

    <footer>
      <span>Generated by <a href="https://github.com/jdishongh3/flowproof">jdishongh3/flowproof</a> • <a href="./studio.html">Open Live Browser Model-Checker Studio &rarr;</a></span>
      <span>Author: Jacob William Dishongh (<a href="https://github.com/jdishongh3">@jdishongh3</a>)</span>
    </footer>
  </main>
  <script>
    const btnVuln = document.getElementById('btn-vuln');
    const btnSafe = document.getElementById('btn-safe');
    const edges = document.querySelectorAll('.attack-edge');
    const shields = document.querySelectorAll('.mincut-shield');
    const rows = document.querySelectorAll('.path-row');
    const kVerdict = document.getElementById('kpi-verdict');
    const kPaths = document.getElementById('kpi-paths');
    const kRisk = document.getElementById('kpi-risk');

    function setMode(safe) {{
      btnVuln.classList.toggle('active-vuln', !safe);
      btnSafe.classList.toggle('active-safe', safe);
      shields.forEach(s => s.style.opacity = safe ? '1' : '0');
      edges.forEach(e => {{
        e.setAttribute('stroke', safe ? '#22c55e' : '#ef4444');
        e.setAttribute('stroke-dasharray', safe ? '5,5' : '');
        e.setAttribute('stroke-opacity', safe ? '0.32' : '0.45');
        e.setAttribute('stroke-width', '2');
        e.setAttribute('marker-end', safe ? 'url(#arrow-green)' : 'url(#arrow-red)');
      }});
      kVerdict.textContent = safe ? '{_esc(plan.post_remediation_report.verdict)}' : '{_esc(report.verdict)}';
      kVerdict.style.color = safe ? '{post_verdict_color}' : '{base_verdict_color}';
      kPaths.textContent = safe ? '{plan.post_remediation_report.critical_high_count}' : '{report.critical_high_count}';
      kPaths.style.color = safe ? '{post_verdict_color}' : '{base_verdict_color}';
      kRisk.textContent = safe ? '{plan.post_remediation_report.risk_score}' : '{report.risk_score}';
      kRisk.style.color = safe ? '{post_verdict_color}' : '{base_risk_color}';
      rows.forEach(r => r.classList.remove('selected'));
    }}

    btnVuln.addEventListener('click', () => setMode(false));
    btnSafe.addEventListener('click', () => setMode(true));

    rows.forEach(row => row.addEventListener('click', () => {{
      setMode(false);
      rows.forEach(r => r.classList.remove('selected'));
      row.classList.add('selected');
      const pid = row.dataset.pathId;
      edges.forEach(e => {{
        const hit = (e.dataset.paths || '').split(' ').includes(pid);
        e.setAttribute('stroke-opacity', hit ? '1.0' : '0.12');
        e.setAttribute('stroke-width', hit ? '3.5' : '1.5');
      }});
    }}));
  </script>
</body>
</html>
"""


def write_html_audit_report(
    ecosystem: EcosystemModel,
    report: VerificationReport,
    plan: RemediationPlan,
    output_path: Path,
) -> Path:
    return atomic_write_text(output_path, render_html_audit_report(ecosystem, report, plan))
