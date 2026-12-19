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

    new_paths = tuple(p for sig, p in cand_by_sig.items() if sig not in base_by_sig)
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
