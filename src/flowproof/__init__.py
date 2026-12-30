"""
flowproof: Bounded Model Checker, Multi-Turn Attack-Path Synthesizer, Exact Minimum Hitting-Set
Remediation Solver, Differential PR Gate & SARIF 2.1.0 Verifier for MCP & Agentic AI Ecosystems.

Author: Jacob William Dishongh (@jdishongh3)
Repository: https://github.com/jdishongh3/flowproof
"""

from flowproof.checker import verify_ecosystem
from flowproof.diff import DiffReport, diff_ecosystems
from flowproof.ingest import analyze_semantic_bandwidth, infer_capabilities, ingest_dict, ingest_file
from flowproof.models import (
    AttackPath,
    CapabilityProfile,
    Confidentiality,
    EcosystemModel,
    HardeningControl,
    Integrity,
    RemediationPlan,
    ToolSpec,
    VerificationReport,
    WitnessStep,
)
from flowproof.remediate import (
    synthesize_mcp_lattice_policy,
    synthesize_optimal_remediation,
    verify_proof_certificate,
)
from flowproof.report import render_html_audit_report, write_html_audit_report
from flowproof.sarif import to_sarif_dict, write_sarif_file

__all__ = [
    "AttackPath",
    "CapabilityProfile",
    "Confidentiality",
    "DiffReport",
    "EcosystemModel",
    "HardeningControl",
    "Integrity",
    "RemediationPlan",
    "ToolSpec",
    "VerificationReport",
    "WitnessStep",
    "analyze_semantic_bandwidth",
    "diff_ecosystems",
    "infer_capabilities",
    "ingest_dict",
    "ingest_file",
    "render_html_audit_report",
    "synthesize_mcp_lattice_policy",
    "synthesize_optimal_remediation",
    "to_sarif_dict",
    "verify_ecosystem",
    "verify_proof_certificate",
    "write_html_audit_report",
    "write_sarif_file",
]

__version__ = "0.1.0"
