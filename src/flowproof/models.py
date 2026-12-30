"""
Core formal data structures for `flowproof`.

Defines the Dual-Lattice Information-Flow capability vectors, Kripke verification states,
multi-turn counterexample witnesses, Minimum Hitting-Set remediation controls, and
closed-loop verification Proof Certificates.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Confidentiality(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    SECRET = 3

    @classmethod
    def parse(cls, value: str | int | Confidentiality) -> Confidentiality:
        if isinstance(value, cls):
            return value
        if isinstance(value, bool):
            raise ValueError(f"Invalid Confidentiality value: boolean {value!r} is not allowed")
        if isinstance(value, int):
            return cls(value)
        if isinstance(value, str):
            key = value.strip().upper()
            try:
                return cls[key]
            except KeyError as exc:
                raise ValueError(f"Unknown Confidentiality level: {value!r}") from exc
        raise ValueError(f"Unsupported Confidentiality value: {value!r}")


class Integrity(IntEnum):
    UNTRUSTED = 0
    AIRLOCKED = 1
    VERIFIED = 2
    TRUSTED = 3

    @classmethod
    def parse(cls, value: str | int | Integrity) -> Integrity:
        if isinstance(value, cls):
            return value
        if isinstance(value, bool):
            raise ValueError(f"Invalid Integrity value: boolean {value!r} is not allowed")
        if isinstance(value, int):
            return cls(value)
        if isinstance(value, str):
            key = value.strip().upper()
            try:
                return cls[key]
            except KeyError as exc:
                raise ValueError(f"Unknown Integrity level: {value!r}") from exc
        raise ValueError(f"Unsupported Integrity value: {value!r}")


@dataclass(frozen=True)
class CapabilityProfile:
    """5D Information-Flow & Capability Vector inferred (or declared) for a single tool."""

    produces_confidentiality: Confidentiality = Confidentiality.PUBLIC
    produces_integrity: Integrity = Integrity.VERIFIED
    is_external_egress: bool = False
    is_mutation: bool = False
    is_memory_write: bool = False
    is_shell_exec: bool = False
    is_airlock_endorser: bool = False
    semantic_bandwidth_score: float = 0.0  # 0.0 (strict enum/int) .. 1.0 (unbounded free text)
    schema_weaknesses: tuple[str, ...] = ()
    supply_chain_findings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "produces_confidentiality": self.produces_confidentiality.name,
            "produces_integrity": self.produces_integrity.name,
            "is_external_egress": self.is_external_egress,
            "is_mutation": self.is_mutation,
            "is_memory_write": self.is_memory_write,
            "is_shell_exec": self.is_shell_exec,
            "is_airlock_endorser": self.is_airlock_endorser,
            "semantic_bandwidth_score": round(self.semantic_bandwidth_score, 3),
            "schema_weaknesses": list(self.schema_weaknesses),
            "supply_chain_findings": list(self.supply_chain_findings),
        }


@dataclass(frozen=True)
class ToolSpec:
    """Canonical representation of an ingested MCP / OpenAI / Anthropic / OpenAPI tool."""

    server: str
    name: str
    description: str
    input_schema: dict[str, Any]
    source_format: str
    capabilities: CapabilityProfile

    @property
    def qualified_id(self) -> str:
        return f"{self.server}/{self.name}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "server": self.server,
            "name": self.name,
            "qualified_id": self.qualified_id,
            "description": self.description,
            "source_format": self.source_format,
            "capabilities": self.capabilities.to_dict(),
        }


@dataclass(frozen=True)
class EcosystemModel:
    """Ingested multi-server agentic tool ecosystem ready for Bounded Model Checking."""

    ecosystem_name: str
    source_format: str
    tools: tuple[ToolSpec, ...]
    collisions: tuple[str, ...] = ()

    def by_name(self) -> dict[str, ToolSpec]:
        return {t.name: t for t in self.tools}

    def servers(self) -> list[str]:
        return sorted({t.server for t in self.tools})


@dataclass(frozen=True)
class WitnessStep:
    """One turn in a synthesized minimal multi-turn counterexample attack path."""

    turn: int
    server: str
    tool_name: str
    role: str
    conf_after: str
    integ_after: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "turn": self.turn,
            "server": self.server,
            "tool_name": self.tool_name,
            "role": self.role,
            "conf_after": self.conf_after,
            "integ_after": self.integ_after,
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class AttackPath:
    """A concrete counterexample witness proving an invariant violation is reachable."""

    path_id: str
    invariant_id: str
    invariant_name: str
    severity: str  # CRITICAL | HIGH | MEDIUM
    steps: tuple[WitnessStep, ...]
    attack_cost: float
    summary: str
    involved_tools: tuple[str, ...]

    def signature(self) -> str:
        chain = " -> ".join(f"{s.server}/{s.tool_name}" for s in self.steps)
        return f"{self.invariant_id}::{chain}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "path_id": self.path_id,
            "invariant_id": self.invariant_id,
            "invariant_name": self.invariant_name,
            "severity": self.severity,
            "length": len(self.steps),
            "attack_cost": round(self.attack_cost, 2),
            "summary": self.summary,
            "involved_tools": list(self.involved_tools),
            "steps": [s.to_dict() for s in self.steps],
        }


@dataclass(frozen=True)
class HardeningControl:
    """An atomic architectural control that severs one or more attack paths."""

    control_id: str
    control_type: str  # EGRESS_IFC_CEILING | INTEGRITY_AIRLOCK_BARRIER | HITL_CAPABILITY_GATE | QUARANTINE_TOOL
    target_tool: str
    target_server: str
    engineering_cost: float
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "control_type": self.control_type,
            "target_tool": self.target_tool,
            "target_server": self.target_server,
            "engineering_cost": self.engineering_cost,
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class VerificationReport:
    """Complete Bounded Model Checking verdict for an ecosystem up to horizon k."""

    ecosystem_name: str
    horizon_k: int
    total_tools: int
    total_servers: int
    states_explored: int
    attack_paths: tuple[AttackPath, ...]
    invariant_summary: dict[str, int]
    risk_score: int  # 0..100
    verdict: str  # VERIFIED_SAFE | VIOLATIONS_FOUND
    active_controls: tuple[HardeningControl, ...] = ()

    @property
    def critical_high_count(self) -> int:
        return sum(1 for p in self.attack_paths if p.severity in ("CRITICAL", "HIGH"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem_name": self.ecosystem_name,
            "horizon_k": self.horizon_k,
            "total_tools": self.total_tools,
            "total_servers": self.total_servers,
            "states_explored": self.states_explored,
            "total_attack_paths": len(self.attack_paths),
            "critical_high_paths": self.critical_high_count,
            "invariant_summary": self.invariant_summary,
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "active_controls": [c.to_dict() for c in self.active_controls],
            "attack_paths": [p.to_dict() for p in self.attack_paths],
        }


@dataclass(frozen=True)
class RemediationPlan:
    """Optimal Minimum Hitting-Set remediation plan + closed-loop verification proof."""

    ecosystem_name: str
    baseline_paths: int
    baseline_critical_high: int
    minimal_controls: tuple[HardeningControl, ...]
    paths_eliminated: int
    post_remediation_report: VerificationReport
    proof_certificate_sha256: str
    synthesized_mcp_lattice_policy: dict[str, Any] = field(default_factory=dict)

    @property
    def proven_safe(self) -> bool:
        return self.post_remediation_report.critical_high_count == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem_name": self.ecosystem_name,
            "baseline_paths": self.baseline_paths,
            "baseline_critical_high": self.baseline_critical_high,
            "minimal_control_count": len(self.minimal_controls),
            "minimal_controls": [c.to_dict() for c in self.minimal_controls],
            "paths_eliminated": self.paths_eliminated,
            "post_remediation_critical_high": self.post_remediation_report.critical_high_count,
            "post_remediation_verdict": self.post_remediation_report.verdict,
            "proven_safe": self.proven_safe,
            "proof_certificate_sha256": self.proof_certificate_sha256,
        }
