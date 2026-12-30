"""
Differential Security Verification Engine (`flowproof diff baseline.json candidate.json`).

Compares two snapshots of an agentic tool ecosystem (e.g., `main` vs a Pull Request) to surface
emergent multi-turn attack paths created by adding or modifying a single tool—even when that tool
appears completely benign in isolation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from flowproof.checker import verify_ecosystem
from flowproof.models import AttackPath, EcosystemModel, VerificationReport


@dataclass(frozen=True)
class DiffReport:
    baseline_name: str
    candidate_name: str
    horizon_k: int
    added_tools: tuple[str, ...]
    removed_tools: tuple[str, ...]
    new_attack_paths: tuple[AttackPath, ...]
    resolved_attack_paths: tuple[AttackPath, ...]
    baseline_risk_score: int
    candidate_risk_score: int
    risk_delta: int
    pr_gate_verdict: str  # PASS | FAIL_REGRESSION
    baseline_report: VerificationReport
    candidate_report: VerificationReport

    @property
    def has_critical_or_high_regression(self) -> bool:
        return any(p.severity in ("CRITICAL", "HIGH") for p in self.new_attack_paths)

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_name": self.baseline_name,
            "candidate_name": self.candidate_name,
            "horizon_k": self.horizon_k,
            "added_tools": list(self.added_tools),
            "removed_tools": list(self.removed_tools),
            "new_attack_paths_count": len(self.new_attack_paths),
            "resolved_attack_paths_count": len(self.resolved_attack_paths),
            "baseline_risk_score": self.baseline_risk_score,
            "candidate_risk_score": self.candidate_risk_score,
            "risk_delta": self.risk_delta,
            "pr_gate_verdict": self.pr_gate_verdict,
            "new_attack_paths": [p.to_dict() for p in self.new_attack_paths],
            "resolved_attack_paths": [p.to_dict() for p in self.resolved_attack_paths],
        }


def _phi5_finding_tokens(ecosystem: EcosystemModel) -> dict[str, set[str]]:
    """Map each PHI5 signature to its exact underlying finding set for regression comparison."""
    tokens: dict[str, set[str]] = {}
    for collision in ecosystem.collisions:
        tname, _, srv_part = collision.partition(":servers=")
        sig = f"PHI5_SUPPLY_CHAIN_SHADOWING::multi-server/{tname}"
        counts: dict[str, int] = {}
        for srv in (s for s in srv_part.split(",") if s):
            counts[srv] = counts.get(srv, 0) + 1
            tokens.setdefault(sig, set()).add(f"{srv}#{counts[srv]}")
    for tool in ecosystem.tools:
        if tool.capabilities.supply_chain_findings:
            sig = f"PHI5_SUPPLY_CHAIN_SHADOWING::{tool.server}/{tool.name}"
            tokens.setdefault(sig, set()).update(tool.capabilities.supply_chain_findings)
    return tokens


def diff_ecosystems(
    baseline: EcosystemModel,
    candidate: EcosystemModel,
    *,
    horizon_k: int = 6,
) -> DiffReport:
    base_rep = verify_ecosystem(baseline, horizon_k=horizon_k)
    cand_rep = verify_ecosystem(candidate, horizon_k=horizon_k)

    base_tools = {t.qualified_id for t in baseline.tools}
    cand_tools = {t.qualified_id for t in candidate.tools}

    base_by_sig = {p.signature(): p for p in base_rep.attack_paths}
    cand_by_sig = {p.signature(): p for p in cand_rep.attack_paths}

    base_phi5_tokens = _phi5_finding_tokens(baseline)
    cand_phi5_tokens = _phi5_finding_tokens(candidate)

    new_list: list[AttackPath] = []
    for sig, p in cand_by_sig.items():
        if sig not in base_by_sig:
            new_list.append(p)
        elif p.invariant_id == "PHI5_SUPPLY_CHAIN_SHADOWING":
            # Detect newly introduced supply-chain payloads or colliding servers on an existing tool
            if cand_phi5_tokens.get(sig, set()) - base_phi5_tokens.get(sig, set()):
                new_list.append(p)

    new_paths = tuple(new_list)
    resolved_paths = tuple(p for sig, p in base_by_sig.items() if sig not in cand_by_sig)

    risk_delta = cand_rep.risk_score - base_rep.risk_score
    has_reg = any(p.severity in ("CRITICAL", "HIGH") for p in new_paths)
    verdict = "FAIL_REGRESSION" if has_reg else "PASS"

    return DiffReport(
        baseline_name=baseline.ecosystem_name,
        candidate_name=candidate.ecosystem_name,
        horizon_k=horizon_k,
        added_tools=tuple(sorted(cand_tools - base_tools)),
        removed_tools=tuple(sorted(base_tools - cand_tools)),
        new_attack_paths=new_paths,
        resolved_attack_paths=resolved_paths,
        baseline_risk_score=base_rep.risk_score,
        candidate_risk_score=cand_rep.risk_score,
        risk_delta=risk_delta,
        pr_gate_verdict=verdict,
        baseline_report=base_rep,
        candidate_report=cand_rep,
    )
