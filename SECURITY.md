# Security Policy, Formal Soundness Scope & Limitations

## Formal Verification Scope

`flowproof` performs **static Bounded Model Checking (BMC)** over the Dual-Lattice Kripke transition system induced by a set of agentic tool definitions (MCP manifests, OpenAI/Anthropic tool schemas, or OpenAPI 3.x specs) up to a configurable trajectory horizon $k$.

### What `flowproof` Proves (Under Its Model)
- **Reachability of Multi-Turn Invariant Violations ($\Phi_1\dots\Phi_6$):** If a multi-turn sequence of $\le k$ tool calls violates Bell-LaPadula non-interference (Lethal Trifecta exfiltration), Biba integrity (Confused Deputy privileged mutation), persistent memory hygiene, RCE/shell containment, or cross-server MCP collision/shadowing rules, `flowproof` synthesizes a concrete minimal-length counterexample witness.
- **Exact Minimum Hitting-Set Remediation:** Computes the minimal set of architectural controls (Two-Room Airlock endorsement, egress confidentiality ceiling, HITL capability gate, or tool quarantine) that severs 100% of discovered attack paths, then re-runs the bounded model checker under the synthesized `mcp-lattice` policy to issue a closed-loop **Proof Certificate** (`0` reachable paths up to horizon $k$).

### Explicit Modeling Assumptions & Limitations
- Static tool classification infers capabilities from tool metadata, JSON Schemas, HTTP verbs, and optional explicit annotations. A deliberately deceptive closed-source binary that performs hidden side effects unrelated to its declared interface requires runtime enforcement (e.g., [`jdishongh3/mcp-lattice`](https://github.com/jdishongh3/mcp-lattice)) and OS sandboxing.
- Bounded verification proves absence of counterexamples up to horizon $k$ (default `k=6`, which covers all minimal dual-lattice state transitions because the product lattice $C \times I$ has finite height).

## Reporting a Vulnerability

Please report soundness bugs or verification bypasses privately via GitHub Security Advisories at `https://github.com/jdishongh3/flowproof/security/advisories/new`.
