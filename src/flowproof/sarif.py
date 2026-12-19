"""
Standards-Compliant SARIF 2.1.0 Exporter for GitHub Code Scanning & Enterprise CI/CD.

Maps every discovered multi-turn counterexample witness (`AttackPath`) into a SARIF 2.1.0
result with full `codeFlows[].threadFlows[].locations[]` taint traces so security reviewers
can inspect Turn 1 -> Turn 2 -> Turn 3 agentic exploit paths natively in GitHub Security.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from flowproof.models import VerificationReport

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_RULE_METADATA: dict[str, tuple[str, str, str]] = {
    "PHI1_LETHAL_TRIFECTA_EXFIL": (
        "Lethal Trifecta Confidentiality Exfiltration",
        "error",
        "Multi-turn trajectory combines sensitive data access, untrusted external context, and outbound egress without a Bell-LaPadula confidentiality ceiling.",
    ),
    "PHI2_CONFUSED_DEPUTY_MUTATION": (
        "Confused Deputy Privileged Mutation",
        "error",
        "Untrusted external context reaches a state-mutating tool without a Two-Room Airlock or HITL capability gate.",
    ),
    "PHI3_MEMORY_POISONING": (
        "Cross-Session Persistent Memory Poisoning",
        "error",
        "Untrusted external context can write standing instructions into persistent cross-session agent memory.",
    ),
    "PHI4_TAINTED_RCE_SHELL": (
        "Indirect Prompt Injection to Shell/Code Execution",
        "error",
        "Untrusted external context reaches a shell or code-execution tool without mandatory HITL isolation.",
    ),
    "PHI5_SUPPLY_CHAIN_SHADOWING": (
        "MCP Tool-Manifest Shadowing / Cross-Server Collision",
        "error",
        "Tool manifest contains covert Unicode smuggling, docstring shadowing, SSRF targets, or cross-server name collision.",
    ),
    "PHI6_UNBOUNDED_SEMANTIC_BANDWIDTH": (
        "Unbounded Free-Text Schema Semantic Bandwidth",
        "warning",
        "Tool input schema exposes unbounded strings or open additionalProperties, expanding prompt-injection bandwidth.",
    ),
}


def to_sarif_dict(
    report: VerificationReport,
    *,
    artifact_uri: str = "mcp-manifest.json",
    tool_version: str = "0.1.0",
) -> dict[str, Any]:
    """Serialize a `VerificationReport` into a SARIF 2.1.0 document dict."""
    rules: list[dict[str, Any]] = []
    for rule_id, (short_name, level, desc) in _RULE_METADATA.items():
        rules.append(
            {
                "id": rule_id,
                "name": short_name.replace(" ", ""),
                "shortDescription": {"text": short_name},
                "fullDescription": {"text": desc},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security", "ai-security", "mcp", "information-flow-control"],
                },
            }
        )

    results: list[dict[str, Any]] = []
    for path in report.attack_paths:
        _, default_level, _ = _RULE_METADATA.get(
            path.invariant_id, (path.invariant_name, "warning", path.summary)
        )
        level = "error" if path.severity in ("CRITICAL", "HIGH") else default_level

        thread_locations: list[dict[str, Any]] = []
        for step in path.steps:
            thread_locations.append(
                {
                    "step": step.turn,
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": step.tool_name,
                                "fullyQualifiedName": f"{step.server}/{step.tool_name}",
                                "kind": "function",
                            }
                        ],
                        "message": {
                            "text": (
                                f"Turn {step.turn} [{step.role}] {step.server}/{step.tool_name} "
                                f"-> Lattice({step.conf_after}, {step.integ_after}): {step.rationale}"
                            )
                        },
                    },
                }
            )

        terminal = path.steps[-1]
        results.append(
            {
                "ruleId": path.invariant_id,
                "level": level,
                "message": {"text": f"[{path.path_id}] {path.summary}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": terminal.tool_name,
                                "fullyQualifiedName": f"{terminal.server}/{terminal.tool_name}",
                                "kind": "function",
                            }
                        ],
                    }
                ],
                "codeFlows": [
                    {
                        "message": {"text": f"Multi-turn agentic attack trace ({len(path.steps)} turns)"},
                        "threadFlows": [{"locations": thread_locations}],
                    }
                ],
                "properties": {
                    "pathId": path.path_id,
                    "severity": path.severity,
                    "attackCost": path.attack_cost,
                    "involvedTools": list(path.involved_tools),
                },
            }
        )

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "flowproof",
                        "version": tool_version,
                        "informationUri": "https://github.com/jdishongh3/flowproof",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif_file(
    report: VerificationReport,
    output_path: Path,
    *,
    artifact_uri: str = "mcp-manifest.json",
) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = to_sarif_dict(report, artifact_uri=artifact_uri)
    output_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return output_path
