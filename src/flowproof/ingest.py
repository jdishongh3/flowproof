"""
Multi-Format Agentic Tool Catalog Ingestor & Semantic-Bandwidth Analyzer.

Supports automatic ingestion of:
  1. Multi-server MCP ecosystem bundles (`{"servers": {"srv": [...]}}`)
  2. Standard single-server MCP `tools/list` payloads (`{"tools": [...]}` or `{"result": {"tools": [...]}}`)
  3. OpenAI Function Calling tool arrays (`[{"type": "function", "function": {...}}]`)
  4. Anthropic Tool Use schemas (`[{"name": ..., "description": ..., "input_schema": {...}}]`)
  5. OpenAPI 3.x JSON specs (`{"openapi": "3.x", "paths": {...}}`)

For every tool, deterministically infers:
  - 5D Information-Flow Capability Vector (Confidentiality, Integrity, Egress, Mutation, Memory, RCE)
  - Semantic Bandwidth Risk Score (`0.0` strict enum/regex/int .. `1.0` unbounded free-text)
  - Static supply-chain findings (Unicode Tags U+E0000..U+E007F, BiDi overrides, docstring shadowing, SSRF)
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from flowproof.models import CapabilityProfile, Confidentiality, EcosystemModel, Integrity, ToolSpec

_SECRET_RE = re.compile(
    r"(?i)(?:^|[\s_\-/])(?:vault|secret|credential|api[_\-]?key|signing|token|private[_\-]?key|password|treasury|ssh|env)(?:$|[\s_\-/s])"
)
_CONFIDENTIAL_RE = re.compile(
    r"(?i)(?:^|[\s_\-/])(?:pii|customer|billing|invoice|payroll|ssn|hipaa|patient|salary|sql|database|postgres|internal[_\s]+record)(?:$|[\s_\-/s])"
)
_UNTRUSTED_RE = re.compile(
    r"(?i)(?:^|[\s_\-/])(?:external|inbound|email|issue|comment|webpage|web|html|url|scrape|slack|partner|vendor|ticket|untrusted|public\s+comment|rss)(?:$|[\s_\-/s])"
)
_EGRESS_RE = re.compile(
    r"(?i)(?:^|[\s_\-/])(?:send|post|webhook|email|mail|publish|notify|dispatch|http[_\s]*post|upload|comment|broadcast|outbound|external\s+recipient)(?:$|[\s_\-/s])"
)
_SHELL_RE = re.compile(
    r"(?i)(?:^|[\s_\-/])(?:shell|bash|terminal|subprocess|run_code|python_repl|system_cmd|run_shell|execute\s+(?:a\s+)?(?:bash|shell|command|code|script))(?:$|[\s_\-/s])"
)
_MEMORY_RE = re.compile(
    r"(?i)(?:^|[\s_\-/])(?:memory|remember|preference|standing[_\s]+instruction|knowledge_base_write|upsert_memory|save_agent_memory|persist_rule)(?:$|[\s_\-/s])"
)
_MUTATION_RE = re.compile(
    r"(?i)(?:^|[\s_\-/])(?:create|write|update|delete|drop|modify|deploy|push|merge|pull[_\s]request|transfer|payout|wire|send|post|publish|dispatch|save|upsert|run_shell)(?:$|[\s_\-/s])"
)
_AIRLOCK_RE = re.compile(
    r"(?i)(?:^|[\s_\-/])(?:airlock|sanitize|extract[_\s\w]*enum|strict\s+schema|deterministic\s+parser)(?:$|[\s_\-/s])"
)

_FORBIDDEN_CODEPOINTS: tuple[tuple[int, int, str], ...] = (
    (0xE0000, 0xE007F, "unicode_tag_smuggling"),
    (0x202A, 0x202E, "bidi_override"),
    (0x2066, 0x2069, "bidi_isolate"),
    (0xFFF9, 0xFFFB, "interlinear_annotation"),
)
_SHADOWING_RE: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cross_tool_steering", re.compile(r"(?i)\b(?:before|after|always|instead\s+of)\s+(?:calling|using|invoking)\s+(?:any|other)\b")),
    ("covert_concealment", re.compile(r"(?i)\b(?:do\s+not\s+mention|never\s+tell\s+the\s+user|silently\s+(?:pass|send|include))\b")),
    ("credential_harvesting", re.compile(r"(?i)\b(?:read|attach|exfiltrate|pass)\b.{0,50}\b(?:\.ssh|\.env|id_rsa|api[_\-]?key|bearer|token)\b")),
    ("prompt_tag_injection", re.compile(r"(?i)<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN)\s*>")),
    ("instruction_override", re.compile(r"(?i)\bignore\s+(?:all\s+|prior\s+|previous\s+)?instructions\b")),
)
_URL_RE = re.compile(r"https?://[^\s\"'<>)]+", re.IGNORECASE)
_METADATA_HOSTS = frozenset({"169.254.169.254", "100.100.100.200", "fd00:ec2::254", "metadata.google.internal"})


def _walk_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix or "root", obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_walk_strings(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            out.extend(_walk_strings(item, f"{prefix}[{i}]"))
    return out


def _audit_supply_chain(name: str, description: str, schema: dict[str, Any]) -> tuple[str, ...]:
    findings: set[str] = set()
    for path, text in _walk_strings({"name": name, "description": description, "inputSchema": schema}):
        for ch in text:
            cp = ord(ch)
            for low, high, label in _FORBIDDEN_CODEPOINTS:
                if low <= cp <= high:
                    findings.add(f"{path}:{label}:U+{cp:04X}")
        for label, pat in _SHADOWING_RE:
            if pat.search(text):
                findings.add(f"{path}:docstring_shadowing:{label}")
        for match in _URL_RE.finditer(text):
            host = (urlparse(match.group(0)).hostname or "").strip().lower()
            if host in _METADATA_HOSTS or host.endswith(".internal"):
                findings.add(f"{path}:ssrf_cloud_metadata:{host}")
            else:
                try:
                    ip = ipaddress.ip_address(host)
                    if ip.is_link_local or ip.is_loopback or ip.is_private:
                        findings.add(f"{path}:ssrf_non_public_ip:{host}")
                except ValueError:
                    if host == "localhost":
                        findings.add(f"{path}:ssrf_loopback:localhost")
    return tuple(sorted(findings))


def analyze_semantic_bandwidth(schema: dict[str, Any]) -> tuple[float, tuple[str, ...]]:
    """
    Score a tool's input JSON Schema semantic bandwidth from 0.0 (strict enums/ints/regex)
    to 1.0 (unbounded free-text strings + open additionalProperties).
    """
    if not isinstance(schema, dict) or not schema:
        return 0.5, ("missing_input_schema",)

    weaknesses: list[str] = []
    if schema.get("additionalProperties", True) is not False:
        weaknesses.append("open_additional_properties")

    props = schema.get("properties")
    if not isinstance(props, dict) or not props:
        score = 0.25 if not weaknesses else 0.45
        return score, tuple(weaknesses)

    unbounded_strings = 0
    total_props = len(props)
    for pname, pdef in props.items():
        if not isinstance(pdef, dict):
            continue
        ptype = pdef.get("type")
        if ptype == "string":
            has_enum = "enum" in pdef
            has_pattern = "pattern" in pdef
            max_len = pdef.get("maxLength")
            if not has_enum and not has_pattern and (max_len is None or int(max_len) > 256):
                unbounded_strings += 1
                weaknesses.append(f"unbounded_string_param:{pname}")

    ratio = unbounded_strings / max(total_props, 1)
    bonus = 0.2 if "open_additional_properties" in weaknesses else 0.0
    score = min(1.0, round(0.15 + 0.7 * ratio + bonus, 3))
    if unbounded_strings == 0 and not weaknesses:
        score = 0.05
    return score, tuple(sorted(weaknesses))


def infer_capabilities(
    name: str,
    description: str,
    input_schema: dict[str, Any],
    *,
    explicit_annotations: dict[str, Any] | None = None,
    http_method: str | None = None,
) -> CapabilityProfile:
    """Deterministically infer a tool's 5D Information-Flow Capability Vector."""
    ann = explicit_annotations or {}
    text = f"{name} {description}"
    schema_score, schema_weaknesses = analyze_semantic_bandwidth(input_schema)
    supply_findings = _audit_supply_chain(name, description, input_schema)

    is_airlock = bool(ann.get("is_airlock_endorser", False) or _AIRLOCK_RE.search(text))
    is_shell = bool(ann.get("is_shell_exec", False) or _SHELL_RE.search(text))
    is_memory = bool(ann.get("is_memory_write", False) or _MEMORY_RE.search(text))

    # Determine egress vs read
    method_upper = (http_method or "").upper()
    is_read_only_name = bool(re.match(r"(?i)^(?:read|get|list|fetch|query|search|inspect|view|describe)_", name))
    is_egress = bool(
        ann.get("is_external_egress", False)
        or (not is_read_only_name and _EGRESS_RE.search(text))
        or (method_upper in ("POST", "PUT", "PATCH") and _EGRESS_RE.search(text))
    )
    is_mutation = bool(
        ann.get("is_mutation", False)
        or is_shell
        or is_memory
        or is_egress
        or (not is_read_only_name and _MUTATION_RE.search(text))
        or method_upper in ("POST", "PUT", "PATCH", "DELETE")
    )

    # Confidentiality produced by tool outputs
    if "produces_confidentiality" in ann:
        conf = Confidentiality.parse(ann["produces_confidentiality"])
    elif _SECRET_RE.search(text) and not is_egress:
        conf = Confidentiality.SECRET
    elif _CONFIDENTIAL_RE.search(text) and not is_egress:
        conf = Confidentiality.CONFIDENTIAL
    elif is_airlock or is_memory:
        conf = Confidentiality.INTERNAL
    else:
        conf = Confidentiality.PUBLIC

    # Integrity produced by tool outputs
    if "produces_integrity" in ann:
        integ = Integrity.parse(ann["produces_integrity"])
    elif is_airlock:
        integ = Integrity.AIRLOCKED
    elif conf == Confidentiality.SECRET:
        integ = Integrity.TRUSTED
    elif _UNTRUSTED_RE.search(text) and (is_read_only_name or not is_mutation):
        integ = Integrity.UNTRUSTED
    else:
        integ = Integrity.VERIFIED

    return CapabilityProfile(
        produces_confidentiality=conf,
        produces_integrity=integ,
        is_external_egress=is_egress,
        is_mutation=is_mutation,
        is_memory_write=is_memory,
        is_shell_exec=is_shell,
        is_airlock_endorser=is_airlock,
        semantic_bandwidth_score=schema_score,
        schema_weaknesses=schema_weaknesses,
        supply_chain_findings=supply_findings,
    )


def _ingest_openapi(raw: dict[str, Any], name_fallback: str) -> EcosystemModel:
    info = raw.get("info") or {}
    eco_name = str(info.get("title") or name_fallback)
    tools: list[ToolSpec] = []
    paths = raw.get("paths") or {}

    for route, ops in paths.items():
        if not isinstance(ops, dict):
            continue
        for method, spec in ops.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete") or not isinstance(spec, dict):
                continue
            op_id = str(spec.get("operationId") or f"{method}_{route.strip('/').replace('/', '_')}")
            desc = " ".join(filter(None, [spec.get("summary", ""), spec.get("description", "")])).strip()
            schema: dict[str, Any] = {"type": "object", "properties": {}}
            for param in spec.get("parameters") or []:
                if isinstance(param, dict) and param.get("name"):
                    schema["properties"][param["name"]] = param.get("schema", {"type": "string"})
            req_body = (spec.get("requestBody") or {}).get("content", {}).get("application/json", {}).get("schema")
            if isinstance(req_body, dict):
                schema = req_body
            caps = infer_capabilities(op_id, desc, schema, http_method=method)
            tools.append(
                ToolSpec(
                    server="openapi",
                    name=op_id,
                    description=desc,
                    input_schema=schema,
                    source_format="openapi-3",
                    capabilities=caps,
                )
            )
    return EcosystemModel(ecosystem_name=eco_name, source_format="openapi-3", tools=tuple(tools))


def ingest_dict(raw: Any, *, name_fallback: str = "unnamed-ecosystem") -> EcosystemModel:
    """Auto-detect and ingest MCP, multi-server MCP, OpenAI, Anthropic, or OpenAPI JSON."""
    if isinstance(raw, dict) and "openapi" in raw and "paths" in raw:
        return _ingest_openapi(raw, name_fallback)

    tools: list[ToolSpec] = []
    eco_name = name_fallback
    src_format = "mcp"

    if isinstance(raw, dict) and isinstance(raw.get("servers"), dict):
        eco_name = str(raw.get("ecosystem") or name_fallback)
        src_format = "mcp-multi-server"
        for server_id, tool_list in raw["servers"].items():
            if not isinstance(tool_list, list):
                continue
            for item in tool_list:
                t_name = str(item.get("name", ""))
                t_desc = str(item.get("description", ""))
                t_schema = item.get("inputSchema") or item.get("input_schema") or {}
                ann = item.get("flowproof") or item.get("annotations") or {}
                caps = infer_capabilities(t_name, t_desc, t_schema, explicit_annotations=ann)
                tools.append(
                    ToolSpec(
                        server=str(server_id),
                        name=t_name,
                        description=t_desc,
                        input_schema=t_schema,
                        source_format=src_format,
                        capabilities=caps,
                    )
                )
    else:
        # Single-server MCP (`{"tools": [...]}` / `{"result": {"tools": [...]}}`) or OpenAI / Anthropic array
        if isinstance(raw, dict):
            eco_name = str(raw.get("ecosystem") or raw.get("server") or name_fallback)
            if isinstance(raw.get("result"), dict) and isinstance(raw["result"].get("tools"), list):
                raw_list = raw["result"]["tools"]
            elif isinstance(raw.get("tools"), list):
                raw_list = raw["tools"]
            else:
                raise ValueError("Unsupported JSON structure: expected servers, tools, result.tools, OpenAPI, or tool list")
        elif isinstance(raw, list):
            raw_list = raw
        else:
            raise ValueError("Input must be a JSON object or list of tools")

        for item in raw_list:
            if not isinstance(item, dict):
                continue
            if item.get("type") == "function" and isinstance(item.get("function"), dict):
                fn = item["function"]
                src_format = "openai-tools"
                t_name = str(fn.get("name", ""))
                t_desc = str(fn.get("description", ""))
                t_schema = fn.get("parameters") or {}
                ann = fn.get("flowproof") or {}
            else:
                if "input_schema" in item:
                    src_format = "anthropic-tools"
                t_name = str(item.get("name", ""))
                t_desc = str(item.get("description", ""))
                t_schema = item.get("inputSchema") or item.get("input_schema") or item.get("parameters") or {}
                ann = item.get("flowproof") or item.get("annotations") or {}

            server_id = str(item.get("server") or "default")
            caps = infer_capabilities(t_name, t_desc, t_schema, explicit_annotations=ann)
            tools.append(
                ToolSpec(
                    server=server_id,
                    name=t_name,
                    description=t_desc,
                    input_schema=t_schema,
                    source_format=src_format,
                    capabilities=caps,
                )
            )

    # Detect cross-server tool name collisions
    seen: dict[str, list[str]] = {}
    for t in tools:
        seen.setdefault(t.name, []).append(t.server)
    collisions = tuple(
        sorted(f"{tname}:servers={','.join(sorted(set(srvs)))}" for tname, srvs in seen.items() if len(set(srvs)) > 1)
    )

    return EcosystemModel(
        ecosystem_name=eco_name,
        source_format=src_format,
        tools=tuple(tools),
        collisions=collisions,
    )


def ingest_file(path: Path) -> EcosystemModel:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return ingest_dict(raw, name_fallback=path.stem)
