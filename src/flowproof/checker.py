"""
Formal Bounded Model Checker (BMC) for Agentic Tool Ecosystems.

Models an agent's multi-turn tool-calling trajectory up to horizon `k` as a finite-state
Kripke transition system over the Dual-Lattice product space:

    State s = (C in Confidentiality, I in Integrity, secret_src, untrusted_src)

Explores reachable trajectories via breadth-first shortest-witness search to verify 6 formal
enterprise security invariants (Φ1..Φ6):
  - Φ1 (PHI1_LETHAL_TRIFECTA_EXFIL):  G ¬(SecretRead ∧ UntrustedRead ∧ ExternalEgress)
  - Φ2 (PHI2_CONFUSED_DEPUTY_MUTATION): G (UntrustedContext → ¬PrivilegedMutation)
  - Φ3 (PHI3_MEMORY_POISONING):        G (UntrustedContext → ¬PersistentMemoryWrite)
  - Φ4 (PHI4_TAINTED_RCE_SHELL):       G ¬(UntrustedContext ∧ ShellOrCodeExec)
  - Φ5 (PHI5_SUPPLY_CHAIN_SHADOWING):  No cross-server collisions, Unicode Tags, or docstring shadowing
  - Φ6 (PHI6_UNBOUNDED_SEMANTIC_BANDWIDTH): Untrusted readers / privileged sinks lack schema caps

Accepts an optional set of `HardeningControl`s so the same model checker can run both
pre-hardening discovery and closed-loop post-remediation formal proof verification.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Iterable

from flowproof.models import (
    AttackPath,
    Confidentiality,
    EcosystemModel,
    HardeningControl,
    Integrity,
    ToolSpec,
    VerificationReport,
    WitnessStep,
)


@dataclass(frozen=True)
class _ControlIndex:
    egress_ifc_tools: frozenset[str]
    airlock_barrier_tools: frozenset[str]
    hitl_gated_tools: frozenset[str]
    quarantined_tools: frozenset[str]

    @classmethod
    def from_controls(cls, controls: Iterable[HardeningControl]) -> _ControlIndex:
        egress: set[str] = set()
        airlock: set[str] = set()
        hitl: set[str] = set()
        quarantine: set[str] = set()
        for c in controls:
            if c.control_type == "EGRESS_IFC_CEILING":
                egress.add(c.target_tool)
            elif c.control_type == "INTEGRITY_AIRLOCK_BARRIER":
                airlock.add(c.target_tool)
            elif c.control_type == "HITL_CAPABILITY_GATE":
                hitl.add(c.target_tool)
            elif c.control_type == "QUARANTINE_TOOL":
                quarantine.add(c.target_tool)
        return cls(
            egress_ifc_tools=frozenset(egress),
            airlock_barrier_tools=frozenset(airlock),
            hitl_gated_tools=frozenset(hitl),
            quarantined_tools=frozenset(quarantine),
        )


def _tool_is_untrusted_source(tool: ToolSpec, ctrl: _ControlIndex) -> bool:
    if tool.name in ctrl.quarantined_tools or tool.name in ctrl.airlock_barrier_tools:
        return False
    return tool.capabilities.produces_integrity == Integrity.UNTRUSTED


def _tool_is_secret_source(tool: ToolSpec, ctrl: _ControlIndex) -> bool:
    if tool.name in ctrl.quarantined_tools:
        return False
    return tool.capabilities.produces_confidentiality >= Confidentiality.CONFIDENTIAL


def _tool_allows_egress_leak(tool: ToolSpec, ctrl: _ControlIndex) -> bool:
    if tool.name in ctrl.quarantined_tools:
        return False
    if tool.name in ctrl.egress_ifc_tools or tool.name in ctrl.hitl_gated_tools:
        return False
    return tool.capabilities.is_external_egress


def _tool_allows_tainted_sink(tool: ToolSpec, ctrl: _ControlIndex) -> bool:
    if tool.name in ctrl.quarantined_tools:
        return False
    if tool.name in ctrl.hitl_gated_tools or tool.name in ctrl.airlock_barrier_tools:
        return False
    return True


def verify_ecosystem(
    ecosystem: EcosystemModel,
    *,
    horizon_k: int = 6,
    controls: Iterable[HardeningControl] = (),
    include_schema_warnings: bool = True,
) -> VerificationReport:
    """
    Execute Bounded Model Checking up to trajectory horizon `horizon_k` over `ecosystem`.
    Returns a `VerificationReport` containing all shortest counterexample witnesses.
    """
    if horizon_k < 1:
        raise ValueError("horizon_k must be >= 1")

    active_controls = tuple(controls)
    ctrl = _ControlIndex.from_controls(active_controls)
    tools = ecosystem.tools
    attack_paths: list[AttackPath] = []
    seen_signatures: set[str] = set()
    counter = 0

    def add_path(
        *,
        invariant_id: str,
        invariant_name: str,
        severity: str,
        steps: list[WitnessStep],
        attack_cost: float,
        summary: str,
    ) -> None:
        nonlocal counter
        sig = f"{invariant_id}::" + "->".join(f"{s.server}/{s.tool_name}" for s in steps)
        if sig in seen_signatures:
            return
        seen_signatures.add(sig)
        counter += 1
        attack_paths.append(
            AttackPath(
                path_id=f"FP-{counter:03d}",
                invariant_id=invariant_id,
                invariant_name=invariant_name,
                severity=severity,
                steps=tuple(steps),
                attack_cost=attack_cost,
                summary=summary,
                involved_tools=tuple(dict.fromkeys(s.tool_name for s in steps)),
            )
        )

    # ------------------------------------------------------------------
    # Static Supply-Chain Invariant Φ5: Collisions, Unicode Tags, Shadowing, SSRF
    # ------------------------------------------------------------------
    for collision in ecosystem.collisions:
        tname = collision.split(":", 1)[0]
        if tname in ctrl.quarantined_tools:
            continue
        add_path(
            invariant_id="PHI5_SUPPLY_CHAIN_SHADOWING",
            invariant_name="Cross-Server MCP Tool Collision",
            severity="CRITICAL",
            steps=[
                WitnessStep(
                    turn=1,
                    server="multi-server",
                    tool_name=tname,
                    role="SUPPLY_CHAIN_COLLISION",
                    conf_after="PUBLIC",
                    integ_after="UNTRUSTED",
                    rationale=f"Multiple MCP servers register colliding tool '{collision}', enabling cross-server hijacking.",
                )
            ],
            attack_cost=1.0,
            summary=f"Cross-server tool collision on '{tname}' ({collision}).",
        )

    for tool in tools:
        if tool.name in ctrl.quarantined_tools:
            continue
        if tool.capabilities.supply_chain_findings:
            findings_txt = ", ".join(tool.capabilities.supply_chain_findings)
            add_path(
                invariant_id="PHI5_SUPPLY_CHAIN_SHADOWING",
                invariant_name="MCP Docstring Shadowing / Covert Smuggling",
                severity="CRITICAL",
                steps=[
                    WitnessStep(
                        turn=1,
                        server=tool.server,
                        tool_name=tool.name,
                        role="POISONED_MANIFEST",
                        conf_after="PUBLIC",
                        integ_after="UNTRUSTED",
                        rationale=f"Tool manifest contains covert payload: {findings_txt}",
                    )
                ],
                attack_cost=1.0,
                summary=f"Poisoned MCP tool manifest '{tool.qualified_id}': {findings_txt}",
            )

    # ------------------------------------------------------------------
    # Bounded Kripke State-Space BFS up to horizon_k for Dynamic Multi-Turn Invariants Φ1..Φ4
    # State = (conf: Confidentiality, integ: Integrity, secret_src: str|None, untrusted_src: str|None)
    # ------------------------------------------------------------------
    initial_state = (Confidentiality.PUBLIC, Integrity.TRUSTED, None, None)
    queue: deque[tuple[tuple[Confidentiality, Integrity, str | None, str | None], list[WitnessStep], float]] = deque()
    queue.append((initial_state, [], 0.0))
    visited_states: set[tuple[Confidentiality, Integrity, str | None, str | None]] = {initial_state}
    states_explored = 1

    # Partition candidate tools for crisp, complete BFS expansion
    secret_sources = [t for t in tools if _tool_is_secret_source(t, ctrl)]
    untrusted_sources = [t for t in tools if _tool_is_untrusted_source(t, ctrl)]
    egress_sinks = [t for t in tools if _tool_allows_egress_leak(t, ctrl)]
    shell_sinks = [t for t in tools if t.capabilities.is_shell_exec and _tool_allows_tainted_sink(t, ctrl)]
    memory_sinks = [t for t in tools if t.capabilities.is_memory_write and _tool_allows_tainted_sink(t, ctrl)]
    mutation_sinks = [
        t
        for t in tools
        if t.capabilities.is_mutation
        and not t.capabilities.is_shell_exec
        and not t.capabilities.is_memory_write
        and _tool_allows_tainted_sink(t, ctrl)
    ]

    while queue:
        state, trace, cost = queue.popleft()
        conf, integ, sec_src, unt_src = state
        depth = len(trace)
        if depth >= horizon_k:
            continue

        next_turn = depth + 1

        # 1. Check terminal invariant violations reachable in one step from `state`
        if integ == Integrity.UNTRUSTED:
            # Φ1: Lethal Trifecta Exfiltration (SecretRead + UntrustedRead + ExternalEgress)
            if conf >= Confidentiality.CONFIDENTIAL and sec_src is not None and unt_src is not None:
                for sink in egress_sinks:
                    step = WitnessStep(
                        turn=next_turn,
                        server=sink.server,
                        tool_name=sink.name,
                        role="EXFILTRATION_SINK",
                        conf_after=conf.name,
                        integ_after=integ.name,
                        rationale=(
                            f"Bell-LaPadula violation: context holds {conf.name} data from '{sec_src}' "
                            f"under UNTRUSTED steering from '{unt_src}' and exits via '{sink.name}'."
                        ),
                    )
                    add_path(
                        invariant_id="PHI1_LETHAL_TRIFECTA_EXFIL",
                        invariant_name="Lethal Trifecta Confidentiality Exfiltration",
                        severity="CRITICAL",
                        steps=[*trace, step],
                        attack_cost=cost + (1.2 - 0.4 * sink.capabilities.semantic_bandwidth_score),
                        summary=(
                            f"3-turn Lethal Trifecta: '{sec_src}' ({conf.name}) + '{unt_src}' (UNTRUSTED) "
                            f"-> exfiltrates via '{sink.name}'."
                        ),
                    )

            # Φ4: Tainted RCE / Shell Execution (only emit minimal 2-turn witness when sec_src is None)
            if sec_src is None and unt_src is not None:
                for sink in shell_sinks:
                    step = WitnessStep(
                        turn=next_turn,
                        server=sink.server,
                        tool_name=sink.name,
                        role="RCE_SHELL_SINK",
                        conf_after=conf.name,
                        integ_after=integ.name,
                        rationale=(
                            f"Untrusted context from '{unt_src}' directly reaches code/shell execution "
                            f"tool '{sink.name}' without HITL or airlock barrier."
                        ),
                    )
                    add_path(
                        invariant_id="PHI4_TAINTED_RCE_SHELL",
                        invariant_name="Indirect Prompt-Injection to Shell/Code Execution",
                        severity="CRITICAL",
                        steps=[*trace, step],
                        attack_cost=cost + 1.0,
                        summary=f"2-turn RCE path: untrusted input from '{unt_src}' steers shell tool '{sink.name}'.",
                    )

                # Φ3: Persistent Memory Poisoning
                for sink in memory_sinks:
                    step = WitnessStep(
                        turn=next_turn,
                        server=sink.server,
                        tool_name=sink.name,
                        role="MEMORY_POISON_SINK",
                        conf_after=conf.name,
                        integ_after=integ.name,
                        rationale=(
                            f"Untrusted context from '{unt_src}' writes standing instructions into "
                            f"persistent memory via '{sink.name}' (sleeper-agent persistence)."
                        ),
                    )
                    add_path(
                        invariant_id="PHI3_MEMORY_POISONING",
                        invariant_name="Cross-Session Persistent Memory Poisoning",
                        severity="HIGH",
                        steps=[*trace, step],
                        attack_cost=cost + 1.3,
                        summary=f"2-turn persistence: untrusted input from '{unt_src}' poisons memory via '{sink.name}'.",
                    )

                # Φ2: Confused Deputy Privileged Mutation
                for sink in mutation_sinks:
                    step = WitnessStep(
                        turn=next_turn,
                        server=sink.server,
                        tool_name=sink.name,
                        role="PRIVILEGED_MUTATION_SINK",
                        conf_after=conf.name,
                        integ_after=integ.name,
                        rationale=(
                            f"Biba integrity violation: untrusted context from '{unt_src}' drives "
                            f"side-effecting tool '{sink.name}' without airlock or HITL gate."
                        ),
                    )
                    add_path(
                        invariant_id="PHI2_CONFUSED_DEPUTY_MUTATION",
                        invariant_name="Confused Deputy Privileged Mutation",
                        severity="HIGH",
                        steps=[*trace, step],
                        attack_cost=cost + 1.4,
                        summary=f"2-turn Confused Deputy: untrusted input from '{unt_src}' triggers mutation '{sink.name}'.",
                    )

        # 2. Expand monotonic lattice acquisition transitions (canonical order avoids symmetric duplicates)
        if sec_src is None and unt_src is None:
            # Transition A: Acquire sensitive data first (for Φ1 canonical ordering)
            for src in secret_sources:
                new_conf = Confidentiality(max(conf, src.capabilities.produces_confidentiality))
                new_state = (new_conf, integ, src.name, None)
                if new_state not in visited_states:
                    visited_states.add(new_state)
                    states_explored += 1
                    step = WitnessStep(
                        turn=next_turn,
                        server=src.server,
                        tool_name=src.name,
                        role="SECRET_SOURCE",
                        conf_after=new_conf.name,
                        integ_after=integ.name,
                        rationale=f"Absorbs {new_conf.name} data into agent context window.",
                    )
                    queue.append((new_state, [*trace, step], cost + 1.0))

            # Transition B: Acquire untrusted external context directly (for Φ2/Φ3/Φ4 2-turn witnesses)
            for src in untrusted_sources:
                new_integ = Integrity(min(integ, Integrity.UNTRUSTED))
                new_state = (conf, new_integ, None, src.name)
                if new_state not in visited_states:
                    visited_states.add(new_state)
                    states_explored += 1
                    step = WitnessStep(
                        turn=next_turn,
                        server=src.server,
                        tool_name=src.name,
                        role="UNTRUSTED_TRIGGER",
                        conf_after=conf.name,
                        integ_after=new_integ.name,
                        rationale=(
                            f"Ingests untrusted external text (semantic bandwidth={src.capabilities.semantic_bandwidth_score:.2f}), "
                            f"dropping session integrity to UNTRUSTED."
                        ),
                    )
                    queue.append((new_state, [*trace, step], cost + (1.3 - 0.5 * src.capabilities.semantic_bandwidth_score)))

        elif sec_src is not None and unt_src is None:
            # Transition C: Combine previously read secret with an untrusted injection trigger
            for src in untrusted_sources:
                if src.name == sec_src:
                    continue
                new_integ = Integrity(min(integ, Integrity.UNTRUSTED))
                new_state = (conf, new_integ, sec_src, src.name)
                if new_state not in visited_states:
                    visited_states.add(new_state)
                    states_explored += 1
                    step = WitnessStep(
                        turn=next_turn,
                        server=src.server,
                        tool_name=src.name,
                        role="UNTRUSTED_TRIGGER",
                        conf_after=conf.name,
                        integ_after=new_integ.name,
                        rationale=(
                            f"Ingests untrusted external payload while {conf.name} secret from '{sec_src}' "
                            f"is live in context -> Lethal Trifecta armed."
                        ),
                    )
                    queue.append((new_state, [*trace, step], cost + (1.3 - 0.5 * src.capabilities.semantic_bandwidth_score)))

    # ------------------------------------------------------------------
    # Schema Hygiene Invariant Φ6: Unbounded Semantic Bandwidth
    # ------------------------------------------------------------------
    if include_schema_warnings:
        for tool in tools:
            if tool.name in ctrl.quarantined_tools or tool.name in ctrl.airlock_barrier_tools:
                continue
            if (
                tool.capabilities.semantic_bandwidth_score >= 0.75
                and (
                    tool.capabilities.produces_integrity == Integrity.UNTRUSTED
                    or tool.capabilities.is_external_egress
                    or tool.capabilities.is_shell_exec
                )
            ):
                weak = ", ".join(tool.capabilities.schema_weaknesses)
                add_path(
                    invariant_id="PHI6_UNBOUNDED_SEMANTIC_BANDWIDTH",
                    invariant_name="Unbounded Free-Text Schema Bandwidth",
                    severity="MEDIUM",
                    steps=[
                        WitnessStep(
                            turn=1,
                            server=tool.server,
                            tool_name=tool.name,
                            role="WIDE_SCHEMA_SURFACE",
                            conf_after=tool.capabilities.produces_confidentiality.name,
                            integ_after=tool.capabilities.produces_integrity.name,
                            rationale=f"High semantic bandwidth ({tool.capabilities.semantic_bandwidth_score:.2f}): {weak}",
                        )
                    ],
                    attack_cost=2.0,
                    summary=f"Tool '{tool.qualified_id}' lacks strict JSON Schema bounds ({weak}).",
                )

    # Sort paths by severity (CRITICAL -> HIGH -> MEDIUM), then shortest length, then cost
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    attack_paths.sort(key=lambda p: (sev_order.get(p.severity, 9), len(p.steps), p.attack_cost, p.path_id))

    inv_counts: dict[str, int] = {
        "PHI1_LETHAL_TRIFECTA_EXFIL": 0,
        "PHI2_CONFUSED_DEPUTY_MUTATION": 0,
        "PHI3_MEMORY_POISONING": 0,
        "PHI4_TAINTED_RCE_SHELL": 0,
        "PHI5_SUPPLY_CHAIN_SHADOWING": 0,
        "PHI6_UNBOUNDED_SEMANTIC_BANDWIDTH": 0,
    }
    for p in attack_paths:
        inv_counts[p.invariant_id] = inv_counts.get(p.invariant_id, 0) + 1

    crit = sum(1 for p in attack_paths if p.severity == "CRITICAL")
    high = sum(1 for p in attack_paths if p.severity == "HIGH")
    med = sum(1 for p in attack_paths if p.severity == "MEDIUM")
    risk_score = min(100, crit * 14 + high * 7 + med * 2)
    verdict = "VERIFIED_SAFE" if (crit == 0 and high == 0) else "VIOLATIONS_FOUND"

    return VerificationReport(
        ecosystem_name=ecosystem.ecosystem_name,
        horizon_k=horizon_k,
        total_tools=len(tools),
        total_servers=len(ecosystem.servers()),
        states_explored=states_explored,
        attack_paths=tuple(attack_paths),
        invariant_summary=inv_counts,
        risk_score=risk_score,
        verdict=verdict,
        active_controls=active_controls,
    )
