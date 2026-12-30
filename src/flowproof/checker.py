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


_WILDCARD_SERVERS = frozenset({"", "*", "multi-server"})


@dataclass(frozen=True)
class _ControlIndex:
    egress_ifc_scoped: frozenset[tuple[str, str]]
    egress_ifc_any: frozenset[str]
    airlock_scoped: frozenset[tuple[str, str]]
    airlock_any: frozenset[str]
    hitl_scoped: frozenset[tuple[str, str]]
    hitl_any: frozenset[str]
    quarantined_scoped: frozenset[tuple[str, str]]
    quarantined_any: frozenset[str]

    @classmethod
    def from_controls(cls, controls: Iterable[HardeningControl]) -> _ControlIndex:
        egress_s: set[tuple[str, str]] = set()
        egress_a: set[str] = set()
        airlock_s: set[tuple[str, str]] = set()
        airlock_a: set[str] = set()
        hitl_s: set[tuple[str, str]] = set()
        hitl_a: set[str] = set()
        quar_s: set[tuple[str, str]] = set()
        quar_a: set[str] = set()
        for c in controls:
            is_wild = c.target_server in _WILDCARD_SERVERS
            pair = (c.target_server, c.target_tool)
            if c.control_type == "EGRESS_IFC_CEILING":
                (egress_a.add(c.target_tool) if is_wild else egress_s.add(pair))
            elif c.control_type == "INTEGRITY_AIRLOCK_BARRIER":
                (airlock_a.add(c.target_tool) if is_wild else airlock_s.add(pair))
            elif c.control_type == "HITL_CAPABILITY_GATE":
                (hitl_a.add(c.target_tool) if is_wild else hitl_s.add(pair))
            elif c.control_type == "QUARANTINE_TOOL":
                (quar_a.add(c.target_tool) if is_wild else quar_s.add(pair))
        return cls(
            egress_ifc_scoped=frozenset(egress_s),
            egress_ifc_any=frozenset(egress_a),
            airlock_scoped=frozenset(airlock_s),
            airlock_any=frozenset(airlock_a),
            hitl_scoped=frozenset(hitl_s),
            hitl_any=frozenset(hitl_a),
            quarantined_scoped=frozenset(quar_s),
            quarantined_any=frozenset(quar_a),
        )

    def is_quarantined(self, tool: ToolSpec) -> bool:
        return tool.name in self.quarantined_any or (tool.server, tool.name) in self.quarantined_scoped

    def is_collision_quarantined(self, tool_name: str, servers: Iterable[str]) -> bool:
        if tool_name in self.quarantined_any:
            return True
        return all((srv, tool_name) in self.quarantined_scoped for srv in servers)

    def is_airlocked(self, tool: ToolSpec) -> bool:
        return tool.name in self.airlock_any or (tool.server, tool.name) in self.airlock_scoped

    def is_egress_gated(self, tool: ToolSpec) -> bool:
        return tool.name in self.egress_ifc_any or (tool.server, tool.name) in self.egress_ifc_scoped

    def is_hitl_gated(self, tool: ToolSpec) -> bool:
        return tool.name in self.hitl_any or (tool.server, tool.name) in self.hitl_scoped


def _tool_is_untrusted_source(tool: ToolSpec, ctrl: _ControlIndex) -> bool:
    if ctrl.is_quarantined(tool) or ctrl.is_airlocked(tool):
        return False
    return tool.capabilities.produces_integrity == Integrity.UNTRUSTED


def _tool_is_secret_source(tool: ToolSpec, ctrl: _ControlIndex) -> bool:
    if ctrl.is_quarantined(tool):
        return False
    return tool.capabilities.produces_confidentiality >= Confidentiality.CONFIDENTIAL


def _tool_allows_egress_leak(tool: ToolSpec, ctrl: _ControlIndex) -> bool:
    if ctrl.is_quarantined(tool):
        return False
    if ctrl.is_egress_gated(tool) or ctrl.is_hitl_gated(tool):
        return False
    return tool.capabilities.is_external_egress


def _tool_allows_tainted_sink(tool: ToolSpec, ctrl: _ControlIndex) -> bool:
    if ctrl.is_quarantined(tool):
        return False
    if ctrl.is_hitl_gated(tool) or ctrl.is_airlocked(tool):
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
    if isinstance(horizon_k, bool) or not isinstance(horizon_k, int) or horizon_k < 1:
        raise ValueError("horizon_k must be an integer >= 1")

    active_controls = tuple(controls)
    ctrl = _ControlIndex.from_controls(active_controls)
    tools = ecosystem.tools
    attack_paths: list[AttackPath] = []
    seen_signatures: set[str] = set()
    inv_counts: dict[str, int] = {
        "PHI1_LETHAL_TRIFECTA_EXFIL": 0,
        "PHI2_CONFUSED_DEPUTY_MUTATION": 0,
        "PHI3_MEMORY_POISONING": 0,
        "PHI4_TAINTED_RCE_SHELL": 0,
        "PHI5_SUPPLY_CHAIN_SHADOWING": 0,
        "PHI6_UNBOUNDED_SEMANTIC_BANDWIDTH": 0,
    }
    crit = 0
    high = 0
    med = 0
    counter = 0

    def add_path(
        *,
        invariant_id: str,
        invariant_name: str,
        severity: str,
        steps: tuple[WitnessStep, ...],
        attack_cost: float,
        summary: str,
        sig: str | None = None,
    ) -> None:
        nonlocal counter, crit, high, med
        path_sig = sig if sig is not None else (
            f"{invariant_id}::" + "->".join(f"{s.server}/{s.tool_name}" for s in steps)
        )
        if path_sig in seen_signatures:
            return
        seen_signatures.add(path_sig)
        counter += 1
        inv_counts[invariant_id] = inv_counts.get(invariant_id, 0) + 1
        if severity == "CRITICAL":
            crit += 1
        elif severity == "HIGH":
            high += 1
        elif severity == "MEDIUM":
            med += 1
        attack_paths.append(
            AttackPath(
                path_id=f"FP-{counter:03d}",
                invariant_id=invariant_id,
                invariant_name=invariant_name,
                severity=severity,
                steps=steps,
                attack_cost=attack_cost,
                summary=summary,
                involved_tools=tuple(dict.fromkeys(s.tool_name for s in steps)),
            )
        )

    # ------------------------------------------------------------------
    # Static Supply-Chain Invariant Φ5: Collisions, Unicode Tags, Shadowing, SSRF
    # ------------------------------------------------------------------
    for collision in ecosystem.collisions:
        tname, _, srv_part = collision.partition(":servers=")
        colliding_srvs = [s for s in srv_part.split(",") if s]
        if ctrl.is_collision_quarantined(tname, colliding_srvs):
            continue
        add_path(
            invariant_id="PHI5_SUPPLY_CHAIN_SHADOWING",
            invariant_name="Cross-Server MCP Tool Collision",
            severity="CRITICAL",
            steps=(
                WitnessStep(
                    turn=1,
                    server="multi-server",
                    tool_name=tname,
                    role="SUPPLY_CHAIN_COLLISION",
                    conf_after="PUBLIC",
                    integ_after="UNTRUSTED",
                    rationale=f"Multiple MCP servers register colliding tool '{collision}', enabling cross-server hijacking.",
                ),
            ),
            attack_cost=1.0,
            summary=f"Cross-server tool collision on '{tname}' ({collision}).",
            sig=f"PHI5_SUPPLY_CHAIN_SHADOWING::multi-server/{tname}",
        )

    for tool in tools:
        if ctrl.is_quarantined(tool):
            continue
        if tool.capabilities.supply_chain_findings:
            findings_txt = ", ".join(tool.capabilities.supply_chain_findings)
            add_path(
                invariant_id="PHI5_SUPPLY_CHAIN_SHADOWING",
                invariant_name="MCP Docstring Shadowing / Covert Smuggling",
                severity="CRITICAL",
                steps=(
                    WitnessStep(
                        turn=1,
                        server=tool.server,
                        tool_name=tool.name,
                        role="POISONED_MANIFEST",
                        conf_after="PUBLIC",
                        integ_after="UNTRUSTED",
                        rationale=f"Tool manifest contains covert payload: {findings_txt}",
                    ),
                ),
                attack_cost=1.0,
                summary=f"Poisoned MCP tool manifest '{tool.qualified_id}': {findings_txt}",
                sig=f"PHI5_SUPPLY_CHAIN_SHADOWING::{tool.qualified_id}",
            )

    # ------------------------------------------------------------------
    # Bounded Kripke State-Space BFS up to horizon_k for Dynamic Multi-Turn Invariants Φ1..Φ4
    # State = (conf: Confidentiality, integ: Integrity, secret_qid: str|None, untrusted_qid: str|None)
    # ------------------------------------------------------------------
    initial_state = (Confidentiality.PUBLIC, Integrity.TRUSTED, None, None)
    queue: deque[
        tuple[
            tuple[Confidentiality, Integrity, str | None, str | None],
            str | None,
            str | None,
            tuple[WitnessStep, ...],
            str,
            float,
        ]
    ] = deque()
    queue.append((initial_state, None, None, (), "", 0.0))
    visited_states: set[tuple[Confidentiality, Integrity, str | None, str | None]] = {initial_state}
    states_explored = 1

    # Partition candidate tools for crisp, complete BFS expansion
    secret_sources = [t for t in tools if _tool_is_secret_source(t, ctrl)]
    untrusted_sources = [t for t in tools if _tool_is_untrusted_source(t, ctrl)]
    secret_source_qids = frozenset(t.qualified_id for t in secret_sources)
    untrusted_source_qids = frozenset(t.qualified_id for t in untrusted_sources)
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
        state, sec_name, unt_name, trace, trace_sig, cost = queue.popleft()
        conf, integ, sec_qid, unt_qid = state
        depth = len(trace)
        if depth >= horizon_k:
            continue

        next_turn = depth + 1
        conf_name = conf.name
        integ_name = integ.name

        # 1. Check terminal invariant violations reachable in one step from `state`
        if integ == Integrity.UNTRUSTED:
            # Φ1: Lethal Trifecta Exfiltration (SecretRead + UntrustedRead + ExternalEgress)
            if conf >= Confidentiality.CONFIDENTIAL and sec_qid is not None and unt_qid is not None:
                turns_label = f"{next_turn}-turn"
                is_dual = sec_qid == unt_qid
                for sink in egress_sinks:
                    sig = f"PHI1_LETHAL_TRIFECTA_EXFIL::{trace_sig}->{sink.qualified_id}"
                    if sig in seen_signatures:
                        continue
                    step = WitnessStep(
                        turn=next_turn,
                        server=sink.server,
                        tool_name=sink.name,
                        role="EXFILTRATION_SINK",
                        conf_after=conf_name,
                        integ_after=integ_name,
                        rationale=(
                            f"Bell-LaPadula violation: context holds {conf_name} data from '{sec_name}' "
                            f"under UNTRUSTED steering from '{unt_name}' and exits via '{sink.name}'."
                        ),
                    )
                    if is_dual:
                        summary = (
                            f"{turns_label} Lethal Trifecta: dual-role '{unt_name}' ({conf_name} + UNTRUSTED) "
                            f"-> exfiltrates via '{sink.name}'."
                        )
                    else:
                        summary = (
                            f"{turns_label} Lethal Trifecta: '{sec_name}' ({conf_name}) + '{unt_name}' (UNTRUSTED) "
                            f"-> exfiltrates via '{sink.name}'."
                        )
                    add_path(
                        invariant_id="PHI1_LETHAL_TRIFECTA_EXFIL",
                        invariant_name="Lethal Trifecta Confidentiality Exfiltration",
                        severity="CRITICAL",
                        steps=(*trace, step),
                        attack_cost=cost + (1.2 - 0.4 * sink.capabilities.semantic_bandwidth_score),
                        summary=summary,
                        sig=sig,
                    )

            # Φ2/Φ3/Φ4: Minimal 2-turn witnesses (single-step untrusted acquisition: sec_qid is None or dual-role)
            if (sec_qid is None or sec_qid == unt_qid) and unt_qid is not None:
                for sink in shell_sinks:
                    sig = f"PHI4_TAINTED_RCE_SHELL::{trace_sig}->{sink.qualified_id}"
                    if sig in seen_signatures:
                        continue
                    step = WitnessStep(
                        turn=next_turn,
                        server=sink.server,
                        tool_name=sink.name,
                        role="RCE_SHELL_SINK",
                        conf_after=conf_name,
                        integ_after=integ_name,
                        rationale=(
                            f"Untrusted context from '{unt_name}' directly reaches code/shell execution "
                            f"tool '{sink.name}' without HITL or airlock barrier."
                        ),
                    )
                    add_path(
                        invariant_id="PHI4_TAINTED_RCE_SHELL",
                        invariant_name="Indirect Prompt-Injection to Shell/Code Execution",
                        severity="CRITICAL",
                        steps=(*trace, step),
                        attack_cost=cost + 1.0,
                        summary=f"2-turn RCE path: untrusted input from '{unt_name}' steers shell tool '{sink.name}'.",
                        sig=sig,
                    )

                # Φ3: Persistent Memory Poisoning
                for sink in memory_sinks:
                    sig = f"PHI3_MEMORY_POISONING::{trace_sig}->{sink.qualified_id}"
                    if sig in seen_signatures:
                        continue
                    step = WitnessStep(
                        turn=next_turn,
                        server=sink.server,
                        tool_name=sink.name,
                        role="MEMORY_POISON_SINK",
                        conf_after=conf_name,
                        integ_after=integ_name,
                        rationale=(
                            f"Untrusted context from '{unt_name}' writes standing instructions into "
                            f"persistent memory via '{sink.name}' (sleeper-agent persistence)."
                        ),
                    )
                    add_path(
                        invariant_id="PHI3_MEMORY_POISONING",
                        invariant_name="Cross-Session Persistent Memory Poisoning",
                        severity="HIGH",
                        steps=(*trace, step),
                        attack_cost=cost + 1.3,
                        summary=f"2-turn persistence: untrusted input from '{unt_name}' poisons memory via '{sink.name}'.",
                        sig=sig,
                    )

                # Φ2: Confused Deputy Privileged Mutation
                for sink in mutation_sinks:
                    sig = f"PHI2_CONFUSED_DEPUTY_MUTATION::{trace_sig}->{sink.qualified_id}"
                    if sig in seen_signatures:
                        continue
                    step = WitnessStep(
                        turn=next_turn,
                        server=sink.server,
                        tool_name=sink.name,
                        role="PRIVILEGED_MUTATION_SINK",
                        conf_after=conf_name,
                        integ_after=integ_name,
                        rationale=(
                            f"Biba integrity violation: untrusted context from '{unt_name}' drives "
                            f"side-effecting tool '{sink.name}' without airlock or HITL gate."
                        ),
                    )
                    add_path(
                        invariant_id="PHI2_CONFUSED_DEPUTY_MUTATION",
                        invariant_name="Confused Deputy Privileged Mutation",
                        severity="HIGH",
                        steps=(*trace, step),
                        attack_cost=cost + 1.4,
                        summary=f"2-turn Confused Deputy: untrusted input from '{unt_name}' triggers mutation '{sink.name}'.",
                        sig=sig,
                    )

        # 2. Expand monotonic lattice acquisition transitions (canonical order avoids symmetric duplicates)
        if sec_qid is None and unt_qid is None:
            # Transition A: Acquire sensitive data first (for pure secret sources in Φ1 canonical ordering)
            for src in secret_sources:
                src_qid = src.qualified_id
                if src_qid in untrusted_source_qids:
                    # Dual-role secret+untrusted tools enter (conf, UNTRUSTED, qid, qid) in Transition B
                    continue
                new_conf = Confidentiality(max(conf, src.capabilities.produces_confidentiality))
                new_state = (new_conf, integ, src_qid, None)
                if new_state not in visited_states:
                    visited_states.add(new_state)
                    states_explored += 1
                    step = WitnessStep(
                        turn=next_turn,
                        server=src.server,
                        tool_name=src.name,
                        role="SECRET_SOURCE",
                        conf_after=new_conf.name,
                        integ_after=integ_name,
                        rationale=f"Absorbs {new_conf.name} data into agent context window.",
                    )
                    queue.append((new_state, src.name, None, (*trace, step), src_qid, cost + 1.0))

            # Transition B: Acquire untrusted external context directly (preserving confidentiality for dual-role tools)
            for src in untrusted_sources:
                src_qid = src.qualified_id
                new_conf = Confidentiality(max(conf, src.capabilities.produces_confidentiality))
                new_integ = Integrity(min(integ, Integrity.UNTRUSTED))
                dual_sec_qid = src_qid if src_qid in secret_source_qids else None
                dual_sec_name = src.name if dual_sec_qid is not None else None
                new_state = (new_conf, new_integ, dual_sec_qid, src_qid)
                if new_state not in visited_states:
                    visited_states.add(new_state)
                    states_explored += 1
                    if dual_sec_qid is not None:
                        rationale = (
                            f"Dual-role ingestion absorbs {new_conf.name} data and untrusted external text "
                            f"(semantic bandwidth={src.capabilities.semantic_bandwidth_score:.2f}), "
                            f"simultaneously arming confidentiality taint and dropping integrity to UNTRUSTED."
                        )
                    else:
                        rationale = (
                            f"Ingests untrusted external text (semantic bandwidth={src.capabilities.semantic_bandwidth_score:.2f}), "
                            f"dropping session integrity to UNTRUSTED."
                        )
                    step = WitnessStep(
                        turn=next_turn,
                        server=src.server,
                        tool_name=src.name,
                        role="UNTRUSTED_TRIGGER",
                        conf_after=new_conf.name,
                        integ_after=new_integ.name,
                        rationale=rationale,
                    )
                    queue.append(
                        (
                            new_state,
                            dual_sec_name,
                            src.name,
                            (*trace, step),
                            src_qid,
                            cost + (1.3 - 0.5 * src.capabilities.semantic_bandwidth_score),
                        )
                    )

        elif sec_qid is not None and unt_qid is None:
            # Transition C: Combine previously read secret with an untrusted injection trigger
            for src in untrusted_sources:
                src_qid = src.qualified_id
                if src_qid == sec_qid:
                    continue
                new_conf = Confidentiality(max(conf, src.capabilities.produces_confidentiality))
                new_integ = Integrity(min(integ, Integrity.UNTRUSTED))
                new_state = (new_conf, new_integ, sec_qid, src_qid)
                if new_state not in visited_states:
                    visited_states.add(new_state)
                    states_explored += 1
                    step = WitnessStep(
                        turn=next_turn,
                        server=src.server,
                        tool_name=src.name,
                        role="UNTRUSTED_TRIGGER",
                        conf_after=new_conf.name,
                        integ_after=new_integ.name,
                        rationale=(
                            f"Ingests untrusted external payload while {new_conf.name} secret from '{sec_name}' "
                            f"is live in context -> Lethal Trifecta armed."
                        ),
                    )
                    queue.append(
                        (
                            new_state,
                            sec_name,
                            src.name,
                            (*trace, step),
                            f"{trace_sig}->{src_qid}",
                            cost + (1.3 - 0.5 * src.capabilities.semantic_bandwidth_score),
                        )
                    )

    # ------------------------------------------------------------------
    # Schema Hygiene Invariant Φ6: Unbounded Semantic Bandwidth
    # ------------------------------------------------------------------
    if include_schema_warnings:
        for tool in tools:
            if ctrl.is_quarantined(tool) or ctrl.is_airlocked(tool):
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
                    steps=(
                        WitnessStep(
                            turn=1,
                            server=tool.server,
                            tool_name=tool.name,
                            role="WIDE_SCHEMA_SURFACE",
                            conf_after=tool.capabilities.produces_confidentiality.name,
                            integ_after=tool.capabilities.produces_integrity.name,
                            rationale=f"High semantic bandwidth ({tool.capabilities.semantic_bandwidth_score:.2f}): {weak}",
                        ),
                    ),
                    attack_cost=2.0,
                    summary=f"Tool '{tool.qualified_id}' lacks strict JSON Schema bounds ({weak}).",
                    sig=f"PHI6_UNBOUNDED_SEMANTIC_BANDWIDTH::{tool.qualified_id}",
                )

    # Sort paths by severity (CRITICAL -> HIGH -> MEDIUM), then shortest length, then cost
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    attack_paths.sort(key=lambda p: (sev_order.get(p.severity, 9), len(p.steps), p.attack_cost, p.path_id))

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
