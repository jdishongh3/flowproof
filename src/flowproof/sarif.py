"""
Standards-Compliant SARIF 2.1.0 Exporter for GitHub Code Scanning & Enterprise CI/CD.

Maps every discovered multi-turn counterexample witness (`AttackPath`) into a SARIF 2.1.0
result with full `codeFlows[].threadFlows[].locations[]` taint traces so security reviewers
can inspect Turn 1 -> Turn 2 -> Turn 3 agentic exploit paths natively in GitHub Security.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from flowproof._io import atomic_write_text
from flowproof.models import VerificationReport

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SEVERITY_SCORE = {"CRITICAL": "9.8", "HIGH": "7.5", "MEDIUM": "5.0"}

_RULE_METADATA: dict[str, tuple[str, str, str, str]] = {
    "PHI1_LETHAL_TRIFECTA_EXFIL": (
        "Lethal Trifecta Confidentiality Exfiltration",
        "error",
        "9.8",
        "Multi-turn trajectory combines sensitive data access, untrusted external context, and outbound egress without a Bell-LaPadula confidentiality ceiling.",
    ),
    "PHI2_CONFUSED_DEPUTY_MUTATION": (
        "Confused Deputy Privileged Mutation",
        "error",
        "7.5",
        "Untrusted external context reaches a state-mutating tool without a Two-Room Airlock or HITL capability gate.",
    ),
    "PHI3_MEMORY_POISONING": (
        "Cross-Session Persistent Memory Poisoning",
        "error",
        "7.5",
        "Untrusted external context can write standing instructions into persistent cross-session agent memory.",
    ),
    "PHI4_TAINTED_RCE_SHELL": (
        "Indirect Prompt Injection to Shell/Code Execution",
        "error",
        "9.8",
        "Untrusted external context reaches a shell or code-execution tool without mandatory HITL isolation.",
    ),
    "PHI5_SUPPLY_CHAIN_SHADOWING": (
        "MCP Tool-Manifest Shadowing / Cross-Server Collision",
        "error",
        "9.8",
        "Tool manifest contains covert Unicode smuggling, docstring shadowing, SSRF targets, or cross-server name collision.",
    ),
    "PHI6_UNBOUNDED_SEMANTIC_BANDWIDTH": (
        "Unbounded Free-Text Schema Semantic Bandwidth",
        "warning",
        "5.0",
        "Tool input schema exposes unbounded strings or open additionalProperties, expanding prompt-injection bandwidth.",
    ),
}


def _pascal_rule_name(text: str) -> str:
    return "".join(w[:1].upper() + w[1:] for w in re.split(r"[^A-Za-z0-9]+", text) if w)


def to_sarif_dict(
    report: VerificationReport,
    *,
    artifact_uri: str = "mcp-manifest.json",
    tool_version: str = "0.1.0",
) -> dict[str, Any]:
    """Serialize a `VerificationReport` into an OASIS SARIF 2.1.0 compliant document dict."""
    rules: list[dict[str, Any]] = []
    rule_index_by_id: dict[str, int] = {}
    for idx, (rule_id, (short_name, level, sec_sev, desc)) in enumerate(_RULE_METADATA.items()):
        rule_index_by_id[rule_id] = idx
        rules.append(
            {
                "id": rule_id,
                "name": _pascal_rule_name(short_name),
                "shortDescription": {"text": short_name},
                "fullDescription": {"text": desc},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "security-severity": sec_sev,
                    "tags": ["security", "ai-security", "mcp", "information-flow-control"],
                },
            }
        )

    results: list[dict[str, Any]] = []
    for path in report.attack_paths:
        _, default_level, _, _ = _RULE_METADATA.get(
            path.invariant_id, (path.invariant_name, "warning", "5.0", path.summary)
        )
        level = "error" if path.severity in ("CRITICAL", "HIGH") else default_level

        thread_locations: list[dict[str, Any]] = []
        for step in path.steps:
            thread_locations.append(
                {
                    "executionOrder": step.turn,
                    "importance": "essential",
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

        locations: list[dict[str, Any]] = []
        if path.steps:
            terminal = path.steps[-1]
            locations.append(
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
            )

        fingerprint = hashlib.sha256(path.signature().encode("utf-8")).hexdigest()[:32]
        result_entry: dict[str, Any] = {
            "ruleId": path.invariant_id,
            "level": level,
            "message": {"text": f"[{path.path_id}] {path.summary}"},
            "locations": locations,
            "partialFingerprints": {
                "primaryLocationLineHash": fingerprint,
            },
            "codeFlows": [
                {
                    "message": {"text": f"Multi-turn agentic attack trace ({len(path.steps)} turns)"},
                    "threadFlows": [{"locations": thread_locations}],
                }
            ],
            "properties": {
                "pathId": path.path_id,
                "severity": path.severity,
                "security-severity": _SEVERITY_SCORE.get(path.severity, "5.0"),
                "attackCost": path.attack_cost,
                "involvedTools": list(path.involved_tools),
            },
        }
        if path.invariant_id in rule_index_by_id:
            result_entry["ruleIndex"] = rule_index_by_id[path.invariant_id]
        results.append(result_entry)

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
    doc = to_sarif_dict(report, artifact_uri=artifact_uri)
    return atomic_write_text(output_path, json.dumps(doc, indent=2, allow_nan=False) + "\n")
