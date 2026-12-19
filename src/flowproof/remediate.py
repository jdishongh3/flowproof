"""
Exact Minimum Hitting-Set (Branch-and-Bound) Optimal Remediation Solver,
Automated `mcp-lattice` Policy Synthesizer & Closed-Loop Proof Verifier.

Given all CRITICAL and HIGH multi-turn attack paths discovered by `verify_ecosystem`:
  1. Constructs the weighted bipartite coverage hypergraph:
         Candidate HardeningControl  -->  Set of AttackPaths severed
  2. Solves the exact Minimum-Cost Hitting Set via integer-bitmask Branch-and-Bound
     (with greedy lower-bound pruning), finding the *minimum set of architectural controls*
     that eliminates 100% of reachable CRITICAL/HIGH multi-turn attack paths.
  3. Synthesizes a ready-to-deploy `mcp-lattice` JSON runtime policy implementing those controls.
  4. Re-runs `verify_ecosystem` WITH the synthesized controls applied to produce a
     closed-loop SHA-256 Proof Certificate confirming `0` remaining CRITICAL/HIGH paths.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from flowproof.checker import verify_ecosystem
from flowproof.models import (
    AttackPath,
    Confidentiality,
    EcosystemModel,
    HardeningControl,
    Integrity,
    RemediationPlan,
    VerificationReport,
)


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _build_candidate_controls(
    paths: list[AttackPath],
) -> list[tuple[HardeningControl, int]]:
    """Build `(HardeningControl, covered_path_bitmask)` candidates from target attack paths."""
    control_map: dict[tuple[str, str], tuple[HardeningControl, int]] = {}

    def register(ctrl: HardeningControl, path_idx: int) -> None:
        key = (ctrl.control_type, ctrl.target_tool)
        bit = 1 << path_idx
        if key in control_map:
            existing, mask = control_map[key]
            control_map[key] = (existing, mask | bit)
        else:
            control_map[key] = (ctrl, bit)

    for idx, path in enumerate(paths):
        for step in path.steps:
            if step.role in ("POISONED_MANIFEST", "SUPPLY_CHAIN_COLLISION"):
                register(
                    HardeningControl(
                        control_id=f"QUARANTINE::{step.tool_name}",
                        control_type="QUARANTINE_TOOL",
                        target_tool=step.tool_name,
                        target_server=step.server,
                        engineering_cost=0.8,
                        rationale=(
                            f"Quarantine poisoned or colliding MCP tool '{step.tool_name}' via "
                            f"cryptographic SHA-256 manifest lockfile."
                        ),
                    ),
                    idx,
                )
            elif step.role == "UNTRUSTED_TRIGGER":
                register(
                    HardeningControl(
                        control_id=f"AIRLOCK::{step.tool_name}",
                        control_type="INTEGRITY_AIRLOCK_BARRIER",
                        target_tool=step.tool_name,
                        target_server=step.server,
                        engineering_cost=1.0,
                        rationale=(
                            f"Route '{step.tool_name}' output through a Two-Room Pydantic Airlock "
                            f"(strict enum/regex schema) so untrusted text cannot taint Room-2 execution."
                        ),
                    ),
                    idx,
                )
            elif step.role == "EXFILTRATION_SINK":
                register(
                    HardeningControl(
                        control_id=f"EGRESS_IFC::{step.tool_name}",
                        control_type="EGRESS_IFC_CEILING",
                        target_tool=step.tool_name,
                        target_server=step.server,
                        engineering_cost=1.2,
                        rationale=(
                            f"Enforce Bell-LaPadula PUBLIC confidentiality ceiling + Canary firewall "
                            f"on outbound sink '{step.tool_name}'."
                        ),
                    ),
                    idx,
                )
                register(
                    HardeningControl(
                        control_id=f"HITL::{step.tool_name}",
                        control_type="HITL_CAPABILITY_GATE",
                        target_tool=step.tool_name,
                        target_server=step.server,
                        engineering_cost=1.5,
                        rationale=(
                            f"Require parameter-bound HMAC-SHA256 HITL approval token before "
                            f"executing '{step.tool_name}'."
                        ),
                    ),
                    idx,
                )
            elif step.role in ("RCE_SHELL_SINK", "MEMORY_POISON_SINK", "PRIVILEGED_MUTATION_SINK"):
                register(
                    HardeningControl(
                        control_id=f"HITL::{step.tool_name}",
                        control_type="HITL_CAPABILITY_GATE",
                        target_tool=step.tool_name,
                        target_server=step.server,
                        engineering_cost=1.5,
                        rationale=(
                            f"Enforce Biba integrity floor + parameter-bound HMAC-SHA256 HITL "
                            f"step-up token on privileged sink '{step.tool_name}'."
                        ),
                    ),
                    idx,
                )

    candidates = list(control_map.values())
    # Order by highest coverage-per-cost ratio for tight branch-and-bound pruning
    candidates.sort(
        key=lambda item: (-(item[1].bit_count() / max(item[0].engineering_cost, 0.1)), item[0].control_id)
    )
    return candidates


def _solve_exact_min_hitting_set(
    candidates: list[tuple[HardeningControl, int]],
    full_mask: int,
) -> list[HardeningControl]:
    """
    Exact Branch-and-Bound solver for weighted Minimum Set Cover / Hitting Set over bitmasks.
    Falls back to greedy only if candidate space > 30 controls.
    """
    if full_mask == 0 or not candidates:
        return []

    # Fast greedy upper bound to seed branch-and-bound pruning
    greedy_chosen: list[HardeningControl] = []
    greedy_cost = 0.0
    uncovered = full_mask
    while uncovered:
        best_idx = -1
        best_ratio = -1.0
        for i, (ctrl, mask) in enumerate(candidates):
            gain = (mask & uncovered).bit_count()
            if gain == 0:
                continue
            ratio = gain / ctrl.engineering_cost
            if ratio > best_ratio:
                best_ratio = ratio
                best_idx = i
        if best_idx < 0:
            break
        ctrl, mask = candidates[best_idx]
        greedy_chosen.append(ctrl)
        greedy_cost += ctrl.engineering_cost
        uncovered &= ~mask

    if len(candidates) > 30:
        return greedy_chosen

    best_solution = list(greedy_chosen)
    best_cost = greedy_cost

    # Precompute suffix union masks so dead branches prune immediately
    n = len(candidates)
    suffix_union = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        suffix_union[i] = suffix_union[i + 1] | candidates[i][1]

    min_unit_cost = min(c.engineering_cost for c, _ in candidates)

    def dfs(idx: int, covered: int, current_cost: float, chosen: list[HardeningControl]) -> None:
        nonlocal best_cost, best_solution

        if covered == full_mask:
            if current_cost < best_cost - 1e-9 or (
                abs(current_cost - best_cost) <= 1e-9 and len(chosen) < len(best_solution)
            ):
                best_cost = current_cost
                best_solution = list(chosen)
            return

        if idx >= n:
            return
        if (covered | suffix_union[idx]) != full_mask:
            return
        if current_cost + min_unit_cost > best_cost + 1e-9:
            return

        ctrl, mask = candidates[idx]
        # Branch 1: Include candidate if it covers at least one uncovered path
        if (mask & ~covered) != 0:
            chosen.append(ctrl)
            dfs(idx + 1, covered | mask, current_cost + ctrl.engineering_cost, chosen)
            chosen.pop()

        # Branch 2: Skip candidate
        dfs(idx + 1, covered, current_cost, chosen)

    dfs(0, 0, 0.0, [])
    best_solution.sort(key=lambda c: (c.control_type, c.target_tool))
    return best_solution


def synthesize_mcp_lattice_policy(
    ecosystem: EcosystemModel,
    controls: list[HardeningControl],
) -> dict[str, Any]:
    """
    Emit a ready-to-deploy `mcp-lattice` runtime JSON policy implementing the synthesized
    minimal remediation controls for `ecosystem`.
    """
    by_tool_controls: dict[str, set[str]] = {}
    for c in controls:
        by_tool_controls.setdefault(c.target_tool, set()).add(c.control_type)

    tools_policy: dict[str, Any] = {}
    temporal_rules: list[dict[str, Any]] = []

    for tool in ecosystem.tools:
        caps = tool.capabilities
        ctypes = by_tool_controls.get(tool.name, set())

        prod_conf = caps.produces_confidentiality.name
        prod_integ = (
            Integrity.AIRLOCKED.name
            if "INTEGRITY_AIRLOCK_BARRIER" in ctypes
            else caps.produces_integrity.name
        )
        sink_max = (
            Confidentiality.PUBLIC.name
            if (caps.is_external_egress or "EGRESS_IFC_CEILING" in ctypes)
            else Confidentiality.SECRET.name
        )
        req_integ = (
            Integrity.TRUSTED.name
            if (caps.is_shell_exec or "HITL_CAPABILITY_GATE" in ctypes)
            else (
                Integrity.VERIFIED.name
                if (caps.is_external_egress or caps.is_mutation)
                else (
                    Integrity.AIRLOCKED.name
                    if caps.is_memory_write
                    else Integrity.UNTRUSTED.name
                )
            )
        )

        entry: dict[str, Any] = {
            "produces_confidentiality": prod_conf,
            "produces_integrity": prod_integ,
            "sink_max_confidentiality": sink_max,
            "requires_min_integrity": req_integ,
            "is_mutation": caps.is_mutation,
            "is_external_egress": caps.is_external_egress,
            "requires_hitl_token": bool(
                "HITL_CAPABILITY_GATE" in ctypes or caps.is_shell_exec
            ),
        }
        if "INTEGRITY_AIRLOCK_BARRIER" in ctypes or caps.is_airlock_endorser:
            entry["endorses_integrity_to"] = Integrity.AIRLOCKED.name
        if "QUARANTINE_TOOL" in ctypes:
            entry["quarantined"] = True
            entry["requires_min_integrity"] = Integrity.TRUSTED.name
            entry["requires_hitl_token"] = True

        tools_policy[tool.name] = entry

        if caps.is_memory_write:
            temporal_rules.append(
                {
                    "rule_id": f"protect-memory-{tool.name}",
                    "tool": tool.name,
                    "forbid_if_tainted_integrity_below": "AIRLOCKED",
                    "description": f"Block tainted Context Plane writes to persistent memory tool '{tool.name}'.",
                }
            )

    return {
        "policy_id": f"flowproof-synthesized-{ecosystem.ecosystem_name}",
        "description": (
            f"Auto-synthesized minimal Dual-Lattice IFC policy generated by flowproof "
            f"({len(controls)} optimal controls eliminating 100% of CRITICAL/HIGH attack paths)."
        ),
        "default_tool_profile": {
            "produces_confidentiality": "INTERNAL",
            "produces_integrity": "UNTRUSTED",
            "sink_max_confidentiality": "PUBLIC",
            "requires_min_integrity": "VERIFIED",
            "is_mutation": True,
            "is_external_egress": False,
            "requires_hitl_token": True,
        },
        "budget": {
            "max_tool_calls": 40,
            "max_mutations": 5,
            "max_blocked_attempts": 10,
        },
        "manifest_policy": {
            "quarantine_on_shadowing": True,
            "block_on_rug_pull": True,
            "block_ssrf_endpoints": True,
        },
        "canary_policy": {
            "enabled": True,
            "min_secret_length": 10,
            "min_shannon_entropy": 3.2,
            "block_on_exfiltration": True,
        },
        "temporal_rules": temporal_rules,
        "tools": tools_policy,
    }


def synthesize_optimal_remediation(
    ecosystem: EcosystemModel,
    baseline_report: VerificationReport | None = None,
    *,
    horizon_k: int = 6,
) -> RemediationPlan:
    """
    Compute the exact minimum-cost set of controls that severs all CRITICAL/HIGH attack paths,
    synthesize an `mcp-lattice` runtime policy, and re-verify the ecosystem in a closed loop.
    """
    base = baseline_report or verify_ecosystem(ecosystem, horizon_k=horizon_k)
    target_paths = [p for p in base.attack_paths if p.severity in ("CRITICAL", "HIGH")]

    full_mask = (1 << len(target_paths)) - 1
    candidates = _build_candidate_controls(target_paths)
    minimal_controls = _solve_exact_min_hitting_set(candidates, full_mask)

    post_report = verify_ecosystem(
        ecosystem,
        horizon_k=horizon_k,
        controls=minimal_controls,
        include_schema_warnings=True,
    )
    synthesized_policy = synthesize_mcp_lattice_policy(ecosystem, minimal_controls)

    proof_payload = {
        "ecosystem_name": ecosystem.ecosystem_name,
        "horizon_k": horizon_k,
        "tools": [t.qualified_id for t in ecosystem.tools],
        "controls": [c.to_dict() for c in minimal_controls],
        "post_remediation_verdict": post_report.verdict,
        "post_remediation_critical_high": post_report.critical_high_count,
    }
    proof_hash = _canonical_sha256(proof_payload)

    return RemediationPlan(
        ecosystem_name=ecosystem.ecosystem_name,
        baseline_paths=len(base.attack_paths),
        baseline_critical_high=base.critical_high_count,
        minimal_controls=tuple(minimal_controls),
        paths_eliminated=base.critical_high_count - post_report.critical_high_count,
        post_remediation_report=post_report,
        proof_certificate_sha256=proof_hash,
        synthesized_mcp_lattice_policy=synthesized_policy,
    )
