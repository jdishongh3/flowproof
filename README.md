# `flowproof` — Formal Bounded Model Checker, Attack-Path Synthesizer & Min-Cut Remediator for MCP & Agentic AI

[![CI](https://github.com/jdishongh3/flowproof/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/flowproof/actions/workflows/ci.yml)
[![Live Browser Studio](https://img.shields.io/badge/Live_Studio-In--Browser_Model_Checker-ec4899.svg)](https://jdishongh3.github.io/flowproof/studio.html)
[![Interactive Audit](https://img.shields.io/badge/Enterprise_Audit-Interactive_SVG_Graph-38bdf8.svg)](https://jdishongh3.github.io/flowproof/report.html)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0_(Pure_Stdlib)-22c55e.svg)](pyproject.toml)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0_Code_Scanning-f59e0b.svg)](src/flowproof/sarif.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Author:** **Jacob William Dishongh** ([`@jdishongh3`](https://github.com/jdishongh3)) — Principal AI Security Architect & Adversarial Systems Researcher  
**Live Browser Model-Checker Studio:** [https://jdishongh3.github.io/flowproof/studio.html](https://jdishongh3.github.io/flowproof/studio.html) *(100% client-side — toggle MCP tools or paste custom manifests)*  
**Live 5-Server Enterprise Audit & Proof Certificate:** [https://jdishongh3.github.io/flowproof/report.html](https://jdishongh3.github.io/flowproof/report.html)

`flowproof` brings **formal methods (Bounded Model Checking + Exact Minimum Hitting-Set Optimization)** to enterprise AI agents. Before an agent ever reaches production, `flowproof` ingests your **MCP server manifests, OpenAI/Anthropic tool schemas, or OpenAPI 3.x specs**, mathematically proves whether multi-turn exploit chains exist up to trajectory horizon $k$, synthesizes minimal counterexample witnesses, computes the **exact minimum set of surgical controls** that severs 100% of CRITICAL/HIGH attack paths, emits a ready-to-deploy [`mcp-lattice`](https://github.com/jdishongh3/mcp-lattice) runtime policy, and **re-verifies `0` reachable exploit paths** in a closed-loop **SHA-256 Proof Certificate**—all in **~0.50 ms** with **zero external dependencies**.

---

## Why Static Tool Composition Is an Unsolved Agentic Security Problem

Individual MCP tools often look completely safe in isolation:
- `read_vault_secret` (internal read-only) → safe alone
- `send_customer_receipt` (outbound email) → safe alone
- A developer opens a PR adding **one** new tool: `fetch_external_webpage` (read-only web fetch) → safe alone

Together, they compose into a **3-turn Lethal Trifecta exfiltration chain** (`read_vault_secret → fetch_external_webpage → send_customer_receipt`). `flowproof` treats tool ecosystems as a formal **Kripke Transition System** so security teams catch emergent multi-turn vulnerabilities at **PR time** with native **SARIF 2.1.0 `threadFlow`** traces.

---

## Formal Verification Model & Six Invariants ($\Phi_1 \dots \Phi_6$)

`flowproof` constructs the Dual-Lattice Kripke automaton $M = (S, T, s_0, \Phi)$ over Confidentiality ($C$) × Integrity ($I$) states and runs shortest-witness breadth-first model checking up to horizon $k$:

| Invariant | Formal Property | Severity | What It Catches |
| :--- | :--- | :---: | :--- |
| **$\Phi_1$ Non-Interference** | $\mathbf{G}\neg(\text{SecretRead} \land \text{UntrustedRead} \land \text{ExternalEgress})$ | **CRITICAL** | 3-turn **Lethal Trifecta** confidentiality exfiltration chains |
| **$\Phi_2$ Integrity Barrier** | $\mathbf{G}(\text{UntrustedContext} \rightarrow \neg\text{PrivilegedMutation})$ | **HIGH** | 2-turn **Confused Deputy** side-effecting tool hijacks |
| **$\Phi_3$ Memory Hygiene** | $\mathbf{G}(\text{UntrustedContext} \rightarrow \neg\text{MemoryWrite})$ | **HIGH** | **Sleeper-agent** persistent cross-session memory poisoning |
| **$\Phi_4$ RCE Containment** | $\mathbf{G}\neg(\text{UntrustedContext} \land \text{ShellOrCodeExec})$ | **CRITICAL** | Indirect prompt injection reaching shell / code execution |
| **$\Phi_5$ Supply Chain** | No cross-server tool collisions, Unicode Tags, shadowing, or SSRF | **CRITICAL** | MCP tool collisions, `U+E0000..U+E007F` smuggling, `169.254.169.254` SSRF |
| **$\Phi_6$ Schema Bandwidth** | Bounded string `maxLength` / `enum` / `pattern` & `additionalProperties: false` | **MEDIUM** | Wide free-text prompt-injection channels in JSON Schemas |

---

## Closed-Loop Architecture: Verify → Min-Cut Optimize → Synthesize → Re-Prove

```text
┌───────────────────────────┐   ┌───────────────────────────┐   ┌───────────────────────────┐
│  Multi-Format Ingestor    │   │  Bounded Model Checker    │   │ Exact Branch-and-Bound    │
│ • MCP multi-server JSON   │──►│ • Kripke BFS (horizon k)  │──►│ Min-Hitting-Set Solver    │
│ • OpenAI / Anthropic      │   │ • Shortest witnesses      │   │ • Minimum surgical cut    │
│ • OpenAPI 3.x specs       │   │ • Φ1..Φ6 invariants       │   │ • Synthesizes mcp-lattice │
└───────────────────────────┘   └─────────────┬─────────────┘   └─────────────┬─────────────┘
                                              │                               │
                                              ▼                               ▼
                                ┌───────────────────────────┐   ┌───────────────────────────┐
                                │ DevSecOps PR Gate & CI    │   │ Closed-Loop Re-Verifier   │
                                │ • `flowproof diff`        │   │ • Re-runs BMC w/ controls │
                                │ • SARIF 2.1.0 threadFlows │   │ • Proves 0 Crit/High      │
                                │ • Interactive SVG report  │   │ • SHA-256 Proof Cert      │
                                └───────────────────────────┘   └───────────────────────────┘
```

### Real Result on Bundled 5-Server Enterprise Ecosystem (`postgres`, `github`, `gmail`, `slack`, `workspace`)
- **Unprotected Baseline:** `36` CRITICAL/HIGH multi-turn attack paths (`18` Lethal Trifecta exfiltrations, `12` Confused Deputy mutations, `3` Memory Poisonings, `3` Shell RCEs)
- **Exact Minimum Hitting-Set Solution:** Just **`3` surgical Two-Room Airlocks** (`AIRLOCK::read_github_issue`, `AIRLOCK::read_inbound_email`, `AIRLOCK::read_slack_channel`)
- **Closed-Loop Re-Verification:** **`0 / 36` CRITICAL/HIGH paths remaining → `VERIFIED_SAFE`** (SHA-256 Proof Certificate emitted + ready-to-run `mcp-lattice` runtime policy verified against `mcp_lattice.policy.PolicyConfig`)

---

## Measured Latency (`flowproof bench`)

Zero external runtime dependencies (pure Python stdlib). Measured across 200 full iterations over the 5-server, 13-tool enterprise ecosystem:

| Stage | p50 Latency | p95 Latency |
| :--- | :---: | :---: |
| **Bounded Model Checking ($\Phi_1\dots\Phi_6$, horizon $k=6$)** | **`262 µs`** (`0.26 ms`) | **`296 µs`** |
| **Exact Branch-and-Bound Min-Cut + Closed-Loop Proof** | **`242 µs`** (`0.24 ms`) | **`272 µs`** |
| **Total End-to-End Formal Verification & Proof Synthesis** | **`~0.50 ms`** | **`~0.57 ms`** |

---

## Quickstart & GitHub Actions PR Gate

```bash
git clone https://github.com/jdishongh3/flowproof.git
cd flowproof
python3 -m venv .venv
./.venv/bin/pip install --no-deps -e .

# 1. Run the formal verification test suite (12 unit + E2E tests)
./.venv/bin/python -m unittest discover -s tests -v

# 2. Run the 5-server enterprise audit + min-cut proof + PR regression demo
./.venv/bin/flowproof demo --report enterprise-audit.html --sarif enterprise-audit.sarif

# 3. Synthesize a closed-loop verified `mcp-lattice` runtime policy
./.venv/bin/flowproof remediate examples/enterprise_5server_mcp.json \
  --emit-policy hardened_mcp_lattice_policy.json

# 4. Differential PR Gate (fails with exit code 2 when adding 1 tool completes a Lethal Trifecta)
./.venv/bin/flowproof diff examples/pr_baseline_tools.json examples/pr_candidate_tools.json
```

### Drop-In GitHub Code Scanning (SARIF 2.1.0)
```yaml
- name: Formal Agentic Security Verification (flowproof)
  run: flowproof check mcp-servers.json --horizon 6 --sarif flowproof.sarif
- name: Upload Multi-Turn Taint Traces to GitHub Security
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: flowproof.sarif
```

---

## The Complete `@jdishongh3` Agentic Security Stack

1. **Pre-Deployment Formal Verification & Policy Synthesis:** [`jdishongh3/flowproof`](https://github.com/jdishongh3/flowproof) *(this repository)*
2. **Runtime Wire-Level Dual-Lattice IFC & Forensic Proxy:** [`jdishongh3/mcp-lattice`](https://github.com/jdishongh3/mcp-lattice) *(directly consumes policies synthesized by `flowproof`)*
3. **Enterprise Doctrine & Pydantic Guardrail Primitives:** [`jdishongh3/trajectory-gap`](https://github.com/jdishongh3/trajectory-gap) — companion to *The Trajectory Gap* (**ISBN `979-8-1541-3749-9`**)
