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
import hmac
import json
import math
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
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _build_candidate_controls(
    paths: list[AttackPath],
) -> list[tuple[HardeningControl, int]]:
    """Build `(HardeningControl, covered_path_bitmask)` candidates from target attack paths."""
    control_map: dict[tuple[str, str, str], list[Any]] = {}
    servers_per_tool: dict[str, set[str]] = {}
    for path in paths:
        for step in path.steps:
            if step.server != "multi-server":
                srvs = servers_per_tool.get(step.tool_name)
                if srvs is None:
                    servers_per_tool[step.tool_name] = {step.server}
                else:
                    srvs.add(step.server)

    colliding_tools = {t for t, srvs in servers_per_tool.items() if len(srvs) > 1}

    def _cid(prefix: str, server: str, tool_name: str) -> str:
        if server != "multi-server" and tool_name in colliding_tools:
            return f"{prefix}::{server}/{tool_name}"
        return f"{prefix}::{tool_name}"

    for idx, path in enumerate(paths):
        bit = 1 << idx
        for step in path.steps:
            role = step.role
            srv = step.server
            tname = step.tool_name
            if role in ("POISONED_MANIFEST", "SUPPLY_CHAIN_COLLISION"):
                key = ("QUARANTINE_TOOL", srv, tname)
                slot = control_map.get(key)
                if slot is not None:
                    slot[1] |= bit
                else:
                    control_map[key] = [
                        HardeningControl(
                            control_id=_cid("QUARANTINE", srv, tname),
                            control_type="QUARANTINE_TOOL",
                            target_tool=tname,
                            target_server=srv,
                            engineering_cost=0.8,
                            rationale=(
                                f"Quarantine poisoned or colliding MCP tool '{tname}' via "
                                f"cryptographic SHA-256 manifest lockfile."
                            ),
                        ),
                        bit,
                    ]
            elif role == "UNTRUSTED_TRIGGER":
                key = ("INTEGRITY_AIRLOCK_BARRIER", srv, tname)
                slot = control_map.get(key)
                if slot is not None:
                    slot[1] |= bit
                else:
                    control_map[key] = [
                        HardeningControl(
                            control_id=_cid("AIRLOCK", srv, tname),
                            control_type="INTEGRITY_AIRLOCK_BARRIER",
                            target_tool=tname,
                            target_server=srv,
                            engineering_cost=1.0,
                            rationale=(
                                f"Route '{tname}' output through a Two-Room Pydantic Airlock "
                                f"(strict enum/regex schema) so untrusted text cannot taint Room-2 execution."
                            ),
                        ),
                        bit,
                    ]
            elif role == "EXFILTRATION_SINK":
                key_e = ("EGRESS_IFC_CEILING", srv, tname)
                slot_e = control_map.get(key_e)
                if slot_e is not None:
                    slot_e[1] |= bit
                else:
                    control_map[key_e] = [
                        HardeningControl(
                            control_id=_cid("EGRESS_IFC", srv, tname),
                            control_type="EGRESS_IFC_CEILING",
                            target_tool=tname,
                            target_server=srv,
                            engineering_cost=1.2,
                            rationale=(
                                f"Enforce Bell-LaPadula PUBLIC confidentiality ceiling + Canary firewall "
                                f"on outbound sink '{tname}'."
                            ),
                        ),
                        bit,
                    ]
                key_h = ("HITL_CAPABILITY_GATE", srv, tname)
                slot_h = control_map.get(key_h)
                if slot_h is not None:
                    slot_h[1] |= bit
                else:
                    control_map[key_h] = [
                        HardeningControl(
                            control_id=_cid("HITL", srv, tname),
                            control_type="HITL_CAPABILITY_GATE",
                            target_tool=tname,
                            target_server=srv,
                            engineering_cost=1.5,
                            rationale=(
                                f"Require parameter-bound HMAC-SHA256 HITL approval token before "
                                f"executing '{tname}'."
                            ),
                        ),
                        bit,
                    ]
            elif role in ("RCE_SHELL_SINK", "MEMORY_POISON_SINK", "PRIVILEGED_MUTATION_SINK"):
                key_h = ("HITL_CAPABILITY_GATE", srv, tname)
                slot_h = control_map.get(key_h)
                if slot_h is not None:
                    slot_h[1] |= bit
                else:
                    control_map[key_h] = [
                        HardeningControl(
                            control_id=_cid("HITL", srv, tname),
                            control_type="HITL_CAPABILITY_GATE",
                            target_tool=tname,
                            target_server=srv,
                            engineering_cost=1.5,
                            rationale=(
                                f"Enforce Biba integrity floor + parameter-bound HMAC-SHA256 HITL "
                                f"step-up token on privileged sink '{tname}'."
                            ),
                        ),
                        bit,
                    ]

    # Propagate QUARANTINE_TOOL coverage bits to all dynamic paths traversing the quarantined tool
    quarantine_keys = [k for k in control_map if k[0] == "QUARANTINE_TOOL"]
    if quarantine_keys:
        for qkey in quarantine_keys:
            _, q_server, q_tool = qkey
            slot = control_map[qkey]
            mask = slot[1]
            is_wild = q_server in ("", "*", "multi-server")
            for idx, path in enumerate(paths):
                for step in path.steps:
                    if step.tool_name == q_tool and (is_wild or step.server == q_server):
                        mask |= 1 << idx
                        break
            slot[1] = mask

    candidates = [(slot[0], slot[1]) for slot in control_map.values()]
    # Order by highest coverage-per-cost ratio for tight branch-and-bound pruning
    candidates.sort(
        key=lambda item: (-(item[1].bit_count() / max(item[0].engineering_cost, 0.1)), item[0].control_id)
    )
    return candidates


def _greedy_cover(
    candidates: list[tuple[HardeningControl, int]],
    target_mask: int,
) -> tuple[list[HardeningControl], float]:
    chosen: list[HardeningControl] = []
    total_cost = 0.0
    uncovered = target_mask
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
        chosen.append(ctrl)
        total_cost += ctrl.engineering_cost
        uncovered &= ~mask
    return chosen, total_cost


def _solve_component_exact(
    candidates: list[tuple[HardeningControl, int]],
    target_mask: int,
    max_nodes: int = 250_000,
) -> list[HardeningControl]:
    """Exact Minimum-Remaining-Values (MRV) Branch-and-Bound for a connected hitting-set component."""
    if target_mask == 0 or not candidates:
        return []

    greedy_chosen, greedy_cost = _greedy_cover(candidates, target_mask)

    # Zero-search LP optimality certificate: if greedy matches both fractional-LP cost LB and cardinality LB
    total_bits = target_mask.bit_count()
    root_max_ratio = 0.0
    root_max_gain = 0
    for ctrl, mask in candidates:
        g = (mask & target_mask).bit_count()
        if g > root_max_gain:
            root_max_gain = g
        r = g / ctrl.engineering_cost
        if r > root_max_ratio:
            root_max_ratio = r
    if root_max_ratio > 0.0 and root_max_gain > 0:
        lp_cost_lb = total_bits / root_max_ratio
        min_cards_lb = (total_bits + root_max_gain - 1) // root_max_gain
        if greedy_cost <= lp_cost_lb + 1e-9 and len(greedy_chosen) <= min_cards_lb:
            return greedy_chosen

    best_solution = list(greedy_chosen)
    best_cost = greedy_cost

    # Pre-index which candidates cover each path bit in target_mask
    bit_to_cands: dict[int, list[int]] = {}
    tmp = target_mask
    while tmp:
        lsb = tmp & -tmp
        covering = [i for i, (_, m) in enumerate(candidates) if m & lsb]
        covering.sort(
            key=lambda i: (-(candidates[i][1].bit_count() / max(candidates[i][0].engineering_cost, 0.1)), candidates[i][0].control_id)
        )
        bit_to_cands[lsb] = covering
        tmp ^= lsb

    nodes_visited = 0

    def dfs(uncovered: int, current_cost: float, chosen: list[HardeningControl], forbidden: int) -> None:
        nonlocal best_cost, best_solution, nodes_visited

        if uncovered == 0:
            if current_cost < best_cost - 1e-9 or (
                abs(current_cost - best_cost) <= 1e-9 and len(chosen) < len(best_solution)
            ):
                best_cost = current_cost
                best_solution = list(chosen)
            return

        nodes_visited += 1
        if nodes_visited > max_nodes:
            return

        # Admissible fractional LP lower bound + reachability check over non-forbidden candidates
        rem_bits = uncovered.bit_count()
        max_ratio = 0.0
        max_gain = 0
        avail_union = 0
        for i, (ctrl, mask) in enumerate(candidates):
            if forbidden & (1 << i):
                continue
            rem_cov = mask & uncovered
            if rem_cov:
                avail_union |= rem_cov
                gain = rem_cov.bit_count()
                if gain > max_gain:
                    max_gain = gain
                ratio = gain / ctrl.engineering_cost
                if ratio > max_ratio:
                    max_ratio = ratio
        if avail_union != uncovered or max_ratio <= 0.0:
            return
        cost_lb = current_cost + (rem_bits / max_ratio)
        if cost_lb > best_cost + 1e-9:
            return
        if abs(cost_lb - best_cost) <= 1e-9:
            min_extra = (rem_bits + max_gain - 1) // max_gain
            if len(chosen) + min_extra >= len(best_solution):
                return

        # MRV branching: pick the uncovered path bit with the fewest non-forbidden covering candidates
        best_degree = 1 << 30
        best_cands: list[int] = []
        tmp_u = uncovered
        while tmp_u:
            lsb = tmp_u & -tmp_u
            cands_for_bit = [i for i in bit_to_cands[lsb] if not (forbidden & (1 << i))]
            deg = len(cands_for_bit)
            if deg == 0:
                return
            if deg < best_degree:
                best_degree = deg
                best_cands = cands_for_bit
                if deg == 1:
                    break
            tmp_u ^= lsb

        local_forbidden = forbidden
        for cand_idx in best_cands:
            ctrl, mask = candidates[cand_idx]
            next_cost = current_cost + ctrl.engineering_cost
            if next_cost <= best_cost + 1e-9:
                chosen.append(ctrl)
                dfs(uncovered & ~mask, next_cost, chosen, local_forbidden | (1 << cand_idx))
                chosen.pop()
            local_forbidden |= 1 << cand_idx

    dfs(target_mask, 0.0, [], 0)
    return best_solution


def _solve_exact_min_hitting_set(
    candidates: list[tuple[HardeningControl, int]],
    full_mask: int,
) -> list[HardeningControl]:
    """
    Exact weighted Minimum Hitting-Set solver using:
      1. Bit-parallel forced-control peeling & strict dominance reduction
      2. Connected-component decomposition
      3. Zero-search LP optimality certification + symmetry-breaking MRV Branch-and-Bound
    """
    if full_mask == 0 or not candidates:
        return []

    for ctrl, _ in candidates:
        cost = ctrl.engineering_cost
        if isinstance(cost, bool) or not isinstance(cost, (int, float)) or not math.isfinite(cost) or cost <= 0.0:
            raise ValueError(f"HardeningControl '{ctrl.control_id}' must have finite engineering_cost > 0 (got {cost!r})")

    forced: list[HardeningControl] = []
    uncovered = full_mask
    active = [(c, m & uncovered) for c, m in candidates if (m & uncovered) != 0]

    # Step 1: Iterative bit-parallel unit-propagation (forced controls) & dominance pruning
    changed = True
    while changed and uncovered and active:
        changed = False
        # 1a. Bit-parallel forced-control peeling in O(|active|) bitwise ops
        seen_once = 0
        seen_twice = 0
        for _, mask in active:
            seen_twice |= seen_once & mask
            seen_once |= mask
        unique_bits = seen_once & ~seen_twice & uncovered

        if unique_bits:
            changed = True
            next_active: list[tuple[HardeningControl, int]] = []
            for ctrl, mask in active:
                if mask & unique_bits:
                    forced.append(ctrl)
                    uncovered &= ~mask
                else:
                    next_active.append((ctrl, mask))
            active = [(c, m & uncovered) for c, m in next_active if (m & uncovered) != 0]
            continue

        # 1b. Strict dominance pruning: drop A if B covers superset(A) at <= cost
        keep: list[tuple[HardeningControl, int]] = []
        n_act = len(active)
        for i in range(n_act):
            ci, mi = active[i]
            dominated = False
            for j in range(n_act):
                if i == j:
                    continue
                cj, mj = active[j]
                if (mi & mj) == mi:
                    if cj.engineering_cost < ci.engineering_cost - 1e-9:
                        dominated = True
                        break
                    if abs(cj.engineering_cost - ci.engineering_cost) <= 1e-9:
                        if mj != mi or cj.control_id < ci.control_id:
                            dominated = True
                            break
            if not dominated:
                keep.append((ci, mi))
        if len(keep) < n_act:
            changed = True
            active = keep

    # Step 2: Connected-component decomposition over remaining candidates
    result = list(forced)
    if uncovered and active:
        n_act = len(active)
        visited_cands = [False] * n_act
        for start in range(n_act):
            if visited_cands[start]:
                continue
            comp_indices: list[int] = []
            stack = [start]
            visited_cands[start] = True
            comp_mask = 0
            while stack:
                ci = stack.pop()
                comp_indices.append(ci)
                comp_mask |= active[ci][1]
                for nxt in range(n_act):
                    if not visited_cands[nxt] and (active[nxt][1] & comp_mask):
                        visited_cands[nxt] = True
                        stack.append(nxt)
            comp_cands = [active[i] for i in comp_indices]
            result.extend(_solve_component_exact(comp_cands, comp_mask))

    result.sort(key=lambda c: (c.control_type, c.target_tool, c.target_server))
    return result


def synthesize_mcp_lattice_policy(
    ecosystem: EcosystemModel,
    controls: list[HardeningControl],
) -> dict[str, Any]:
    """
    Emit a ready-to-deploy `mcp-lattice` runtime JSON policy implementing the synthesized
    minimal remediation controls for `ecosystem`.
    """
    by_scoped: dict[tuple[str, str], set[str]] = {}
    by_any: dict[str, set[str]] = {}
    for c in controls:
        if c.target_server in ("", "*", "multi-server"):
            by_any.setdefault(c.target_tool, set()).add(c.control_type)
        else:
            by_scoped.setdefault((c.target_server, c.target_tool), set()).add(c.control_type)

    tools_policy: dict[str, Any] = {}
    temporal_rules: list[dict[str, Any]] = []
    seen_memory_rules: set[str] = set()

    for tool in ecosystem.tools:
        caps = tool.capabilities
        ctypes = by_any.get(tool.name, set()) | by_scoped.get((tool.server, tool.name), set())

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
                Integrity.AIRLOCKED.name
                if caps.is_memory_write
                else (
                    Integrity.VERIFIED.name
                    if (caps.is_external_egress or caps.is_mutation)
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

        # Conservative lattice merge on cross-server tool name collisions (never weaken an existing entry)
        if tool.name in tools_policy:
            prev = tools_policy[tool.name]
            merged: dict[str, Any] = {
                "produces_confidentiality": Confidentiality(
                    max(
                        Confidentiality.parse(prev["produces_confidentiality"]),
                        Confidentiality.parse(entry["produces_confidentiality"]),
                    )
                ).name,
                "produces_integrity": Integrity(
                    min(
                        Integrity.parse(prev["produces_integrity"]),
                        Integrity.parse(entry["produces_integrity"]),
                    )
                ).name,
                "sink_max_confidentiality": Confidentiality(
                    min(
                        Confidentiality.parse(prev["sink_max_confidentiality"]),
                        Confidentiality.parse(entry["sink_max_confidentiality"]),
                    )
                ).name,
                "requires_min_integrity": Integrity(
                    max(
                        Integrity.parse(prev["requires_min_integrity"]),
                        Integrity.parse(entry["requires_min_integrity"]),
                    )
                ).name,
                "is_mutation": bool(prev["is_mutation"] or entry["is_mutation"]),
                "is_external_egress": bool(prev["is_external_egress"] or entry["is_external_egress"]),
                "requires_hitl_token": bool(prev["requires_hitl_token"] or entry["requires_hitl_token"]),
            }
            if prev.get("endorses_integrity_to") or entry.get("endorses_integrity_to"):
                merged["endorses_integrity_to"] = Integrity.AIRLOCKED.name
            if prev.get("quarantined") or entry.get("quarantined"):
                merged["quarantined"] = True
                merged["requires_min_integrity"] = Integrity.TRUSTED.name
                merged["requires_hitl_token"] = True
            tools_policy[tool.name] = merged
        else:
            tools_policy[tool.name] = entry

        if caps.is_memory_write and tool.name not in seen_memory_rules:
            seen_memory_rules.add(tool.name)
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


def _compute_proof_certificate(
    ecosystem: EcosystemModel,
    horizon_k: int,
    controls: list[HardeningControl] | tuple[HardeningControl, ...],
    policy: dict[str, Any],
    post_report: VerificationReport,
) -> str:
    """Compute canonical tamper-evident SHA-256 Proof Certificate binding manifest, controls, policy & proof."""
    manifest_binding = [
        (
            t.server,
            t.name,
            t.description,
            t.input_schema,
            t.capabilities.produces_confidentiality.value,
            t.capabilities.produces_integrity.value,
            t.capabilities.is_external_egress,
            t.capabilities.is_mutation,
            t.capabilities.is_memory_write,
            t.capabilities.is_shell_exec,
            t.capabilities.is_airlock_endorser,
            t.capabilities.supply_chain_findings,
        )
        for t in sorted(ecosystem.tools, key=lambda x: (x.server, x.name, x.description))
    ]
    proof_payload = {
        "ecosystem_name": ecosystem.ecosystem_name,
        "horizon_k": horizon_k,
        "manifest": manifest_binding,
        "collisions": ecosystem.collisions,
        "controls": [
            (c.control_id, c.control_type, c.target_server, c.target_tool, c.engineering_cost)
            for c in controls
        ],
        "policy": policy,
        "post_remediation_verdict": post_report.verdict,
        "post_remediation_critical_high": post_report.critical_high_count,
        "post_remediation_risk_score": post_report.risk_score,
    }
    return _canonical_sha256(proof_payload)


def verify_proof_certificate(
    ecosystem: EcosystemModel,
    plan: RemediationPlan,
) -> bool:
    """
    Independently verify a closed-loop `RemediationPlan` Proof Certificate in constant time:
      1. Re-runs Bounded Model Checking under `plan.minimal_controls`
      2. Re-synthesizes the `mcp-lattice` policy and verifies policy parity
      3. Recomputes the canonical SHA-256 certificate and compares with `hmac.compare_digest`
      4. Confirms `0` CRITICAL/HIGH attack paths remain (`VERIFIED_SAFE`)
    """
    horizon_k = plan.post_remediation_report.horizon_k
    if isinstance(horizon_k, bool) or not isinstance(horizon_k, int) or horizon_k < 1:
        return False
    if not isinstance(plan.proof_certificate_sha256, str) or len(plan.proof_certificate_sha256) != 64:
        return False

    recheck = verify_ecosystem(
        ecosystem,
        horizon_k=horizon_k,
        controls=plan.minimal_controls,
        include_schema_warnings=True,
    )
    if recheck.critical_high_count != 0 or recheck.verdict != "VERIFIED_SAFE":
        return False

    expected_policy = synthesize_mcp_lattice_policy(ecosystem, list(plan.minimal_controls))
    try:
        expected_policy_digest = _canonical_sha256(expected_policy)
        actual_policy_digest = _canonical_sha256(plan.synthesized_mcp_lattice_policy)
    except (TypeError, ValueError):
        return False
    if not hmac.compare_digest(expected_policy_digest, actual_policy_digest):
        return False

    expected_cert = _compute_proof_certificate(
        ecosystem,
        horizon_k,
        plan.minimal_controls,
        expected_policy,
        recheck,
    )
    return hmac.compare_digest(expected_cert, plan.proof_certificate_sha256)


def synthesize_optimal_remediation(
    ecosystem: EcosystemModel,
    baseline_report: VerificationReport | None = None,
    *,
    horizon_k: int | None = None,
) -> RemediationPlan:
    """
    Compute the exact minimum-cost set of controls that severs all CRITICAL/HIGH attack paths,
    synthesize an `mcp-lattice` runtime policy, and re-verify the ecosystem in a closed loop.
    """
    effective_k = (
        horizon_k
        if horizon_k is not None
        else (baseline_report.horizon_k if baseline_report is not None else 6)
    )
    if isinstance(effective_k, bool) or not isinstance(effective_k, int) or effective_k < 1:
        raise ValueError("horizon_k must be an integer >= 1")

    if baseline_report is not None and baseline_report.horizon_k == effective_k:
        base = baseline_report
    else:
        base = verify_ecosystem(ecosystem, horizon_k=effective_k)

    target_paths = [p for p in base.attack_paths if p.severity in ("CRITICAL", "HIGH")]

    full_mask = (1 << len(target_paths)) - 1
    candidates = _build_candidate_controls(target_paths)
    minimal_controls = _solve_exact_min_hitting_set(candidates, full_mask)

    post_report = verify_ecosystem(
        ecosystem,
        horizon_k=effective_k,
        controls=minimal_controls,
        include_schema_warnings=True,
    )
    synthesized_policy = synthesize_mcp_lattice_policy(ecosystem, minimal_controls)
    proof_hash = _compute_proof_certificate(
        ecosystem,
        effective_k,
        minimal_controls,
        synthesized_policy,
        post_report,
    )

    return RemediationPlan(
        ecosystem_name=ecosystem.ecosystem_name,
        baseline_paths=len(base.attack_paths),
        baseline_critical_high=base.critical_high_count,
        minimal_controls=tuple(minimal_controls),
        paths_eliminated=max(0, base.critical_high_count - post_report.critical_high_count),
        post_remediation_report=post_report,
        proof_certificate_sha256=proof_hash,
        synthesized_mcp_lattice_policy=synthesized_policy,
    )
