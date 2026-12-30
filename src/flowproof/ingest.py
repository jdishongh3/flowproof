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
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from flowproof.models import CapabilityProfile, Confidentiality, EcosystemModel, Integrity, ToolSpec

_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:vault|secret|credential|api[_\-]?key|signing|token|private[_\-]?key|password|treasury|ssh|env)s?(?![A-Za-z0-9])"
)
_CONFIDENTIAL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:pii|customer|billing|invoice|payroll|ssn|hipaa|patient|salary|sql|database|postgres|internal[_\s]+record)s?(?![A-Za-z0-9])"
)
_UNTRUSTED_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:external|inbound|email|issue|comment|webpage|web|html|url|scrape|slack|partner|vendor|ticket|untrusted|public\s+comment|rss)s?(?![A-Za-z0-9])"
)
_EGRESS_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:send|post|webhook|email|mail|publish|notify|dispatch|http[_\s]*post|upload|comment|broadcast|outbound|external\s+recipient)s?(?![A-Za-z0-9])"
)
_SHELL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:shell|bash|terminal|subprocess|run_code|python_repl|system_cmd|run_shell|execute\s+(?:a\s+)?(?:bash|shell|command|code|script))s?(?![A-Za-z0-9])"
)
_MEMORY_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:memory|remember|preference|standing[_\s]+instruction|knowledge_base_write|upsert_memory|save_agent_memory|persist_rule)s?(?![A-Za-z0-9])"
)
_MUTATION_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:create|write|update|delete|drop|modify|deploy|push|merge|pull[_\s]request|transfer|payout|wire|send|post|publish|dispatch|save|upsert|run_shell)s?(?![A-Za-z0-9])"
)
_AIRLOCK_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:airlock|sanitize|extract[\s\w]*enum|strict\s+schema|deterministic\s+parser)s?(?![A-Za-z0-9])"
)

_FORBIDDEN_CODEPOINTS: tuple[tuple[int, int, str], ...] = (
    (0xE0000, 0xE007F, "unicode_tag_smuggling"),
    (0xE0100, 0xE01EF, "variation_selector_smuggling"),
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
_URL_RE = re.compile(r"(?:https?|ftp|gopher|dict)://[^\s\"'<>)]+", re.IGNORECASE)
_METADATA_HOSTS = frozenset({
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
})
_IPV4_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
_VACUOUS_PATTERN_RE = re.compile(
    r"^\^?(?:\(\?[aiLmsux-]+\))?(?:\.|\[\\s\\S\]|\[\\S\\s\]|\(\\s\|\\S\)|\(\\S\|\\s\))[*+]?\$?$"
)
_READ_PREFIX_SEP_RE = re.compile(r"(?i)^(?:read|get|list|fetch|query|search|inspect|view|describe)(?:[_\-]|$)")
_READ_PREFIX_CAMEL_RE = re.compile(r"^(?:read|get|list|fetch|query|search|inspect|view|describe)(?=[A-Z])")
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV4_COMPAT_NET = ipaddress.IPv6Network("::/96")
_IPV6_UNSPECIFIED = ipaddress.IPv6Address("::")
_IPV6_LOOPBACK = ipaddress.IPv6Address("::1")


def _safe_str(val: Any, default: str = "") -> str:
    if val is None:
        return default
    return str(val)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard RFC 8259 JSON constant not allowed: {token}")


def _walk_strings(obj: Any, prefix: str = "", _depth: int = 0) -> list[tuple[str, str]]:
    if _depth > 64:
        return []
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix or "root", obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            child_prefix = f"{prefix}.{key_str}" if prefix else key_str
            if isinstance(k, str):
                out.append((f"{prefix}.<key:{k}>" if prefix else f"<key:{k}>", k))
            out.extend(_walk_strings(v, child_prefix, _depth + 1))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            out.extend(_walk_strings(item, f"{prefix}[{i}]", _depth + 1))
    return out


def _normalize_for_shadow_scan(text: str) -> str:
    stripped = "".join(
        ch
        for ch in text
        if unicodedata.category(ch) != "Cf"
        and ord(ch) != 0x00AD
        and not (0xE0000 <= ord(ch) <= 0xE007F)
        and not (0xE0100 <= ord(ch) <= 0xE01EF)
    )
    return unicodedata.normalize("NFKC", stripped)


def _parse_ip_loose(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard IPv4/IPv6, IPv4-mapped IPv6, zone-ID IPv6, and BSD inet_aton IPv4 forms."""
    clean = unquote(host).strip().lower().rstrip(".")
    if not clean:
        return None
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        ip = None
    if ip is not None:
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped is not None:
                return ip.ipv4_mapped
            if ip.sixtofour is not None:
                return ip.sixtofour
            if ip.teredo is not None:
                for embedded in ip.teredo:
                    if (
                        str(embedded) in _METADATA_HOSTS
                        or embedded.is_link_local
                        or embedded.is_loopback
                        or embedded.is_private
                        or embedded.is_unspecified
                    ):
                        return embedded
            if ip in _NAT64_WELL_KNOWN or ip in _NAT64_LOCAL:
                return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if ip in _IPV4_COMPAT_NET and ip not in (_IPV6_UNSPECIFIED, _IPV6_LOOPBACK):
                return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        return ip

    parts = clean.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    vals: list[int] = []
    for part in parts:
        if not _IPV4_PART_RE.fullmatch(part):
            return None
        try:
            if part.startswith(("0x", "0X")):
                vals.append(int(part, 16))
            elif part.startswith("0") and len(part) > 1:
                vals.append(int(part, 8))
            else:
                vals.append(int(part, 10))
        except ValueError:
            return None

    if len(vals) == 1:
        if 0 <= vals[0] <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(vals[0])
    elif len(vals) == 2:
        if 0 <= vals[0] <= 0xFF and 0 <= vals[1] <= 0xFFFFFF:
            return ipaddress.IPv4Address((vals[0] << 24) | vals[1])
    elif len(vals) == 3:
        if 0 <= vals[0] <= 0xFF and 0 <= vals[1] <= 0xFF and 0 <= vals[2] <= 0xFFFF:
            return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | vals[2])
    elif len(vals) == 4:
        if all(0 <= v <= 0xFF for v in vals):
            return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3])
    return None


def _audit_single_url(path: str, cleaned_url: str, findings: set[str]) -> None:
    try:
        parsed = urlparse(cleaned_url)
        scheme = (parsed.scheme or "").lower()
        raw_host = parsed.hostname
    except ValueError:
        findings.add(f"{path}:ssrf_malformed_url:{cleaned_url[:80]}")
        return

    if scheme in ("gopher", "dict"):
        findings.add(f"{path}:ssrf_dangerous_scheme:{scheme}")

    host = (raw_host or "").strip().lower().rstrip(".")
    if not host:
        return
    if host in _METADATA_HOSTS or host.endswith(".internal"):
        findings.add(f"{path}:ssrf_cloud_metadata:{host}")
        return

    ip = _parse_ip_loose(host)
    if ip is not None:
        ip_str = str(ip)
        if ip_str in _METADATA_HOSTS:
            findings.add(f"{path}:ssrf_cloud_metadata:{ip_str}")
        elif (
            ip.is_link_local
            or ip.is_loopback
            or ip.is_private
            or ip.is_unspecified
            or ip.is_reserved
            or ip.is_multicast
        ):
            findings.add(f"{path}:ssrf_non_public_ip:{ip_str}")
    elif host == "localhost" or host.endswith(".localhost"):
        findings.add(f"{path}:ssrf_loopback:{host}")


def _audit_url(path: str, raw_url: str, findings: set[str]) -> None:
    cleaned_url = raw_url.rstrip(".,;:")
    _audit_single_url(path, cleaned_url, findings)
    # Mitigate urllib.parse vs WHATWG backslash-authority confusion (e.g., http://169.254.169.254\@example.com/)
    if "\\" in cleaned_url:
        _audit_single_url(path, cleaned_url.replace("\\", "/"), findings)


def _audit_supply_chain(
    name: str,
    description: str,
    schema: dict[str, Any],
    *,
    extra_texts: tuple[tuple[str, str], ...] = (),
) -> tuple[str, ...]:
    findings: set[str] = set()
    entries = _walk_strings({"name": name, "description": description, "inputSchema": schema})
    entries.extend(extra_texts)
    for path, text in entries:
        for ch in text:
            cp = ord(ch)
            for low, high, label in _FORBIDDEN_CODEPOINTS:
                if low <= cp <= high:
                    findings.add(f"{path}:{label}:U+{cp:04X}")
        norm_text = _normalize_for_shadow_scan(text)
        for label, pat in _SHADOWING_RE:
            if pat.search(text) or (norm_text != text and pat.search(norm_text)):
                findings.add(f"{path}:docstring_shadowing:{label}")
        for match in _URL_RE.finditer(text):
            _audit_url(path, match.group(0), findings)
        if norm_text != text:
            for match in _URL_RE.finditer(norm_text):
                _audit_url(path, match.group(0), findings)
    return tuple(sorted(findings))


def _schema_has_type(pdef: dict[str, Any], target: str) -> bool:
    ptype = pdef.get("type")
    if ptype == target:
        return True
    if isinstance(ptype, list):
        return target in ptype
    return False


def _is_unbounded_string_def(pdef: dict[str, Any]) -> bool:
    enum_val = pdef.get("enum")
    has_enum = isinstance(enum_val, list) and len(enum_val) > 0
    has_const = "const" in pdef
    pat_val = pdef.get("pattern")
    has_pattern = (
        isinstance(pat_val, str)
        and bool(pat_val.strip())
        and not _VACUOUS_PATTERN_RE.fullmatch(pat_val.strip())
    )
    max_len = pdef.get("maxLength")
    has_bounded_max_len = (
        isinstance(max_len, int)
        and not isinstance(max_len, bool)
        and 0 <= max_len <= 256
    )
    return not has_enum and not has_const and not has_pattern and not has_bounded_max_len


def _inspect_schema_prop(
    pname: str,
    pdef: Any,
    weaknesses: list[str],
    _depth: int = 0,
) -> tuple[int, int]:
    """Return `(unbounded_count, inspected_count)` for a property definition."""
    if not isinstance(pdef, dict) or _depth > 16:
        return 0, 1

    if _schema_has_type(pdef, "string"):
        if _is_unbounded_string_def(pdef):
            weaknesses.append(f"unbounded_string_param:{pname}")
            return 1, 1
        return 0, 1

    if _schema_has_type(pdef, "array") and isinstance(pdef.get("items"), dict):
        return _inspect_schema_prop(f"{pname}[]", pdef["items"], weaknesses, _depth + 1)

    if _schema_has_type(pdef, "object") or (pdef.get("type") is None and isinstance(pdef.get("properties"), dict)):
        if isinstance(pdef.get("properties"), dict):
            if pdef.get("additionalProperties", True) is not False:
                weaknesses.append(f"open_additional_properties:{pname}")
            sub_unbounded = 0
            sub_total = 0
            for sub_name, sub_def in pdef["properties"].items():
                u, t = _inspect_schema_prop(f"{pname}.{sub_name}", sub_def, weaknesses, _depth + 1)
                sub_unbounded += u
                sub_total += t
            return sub_unbounded, max(sub_total, 1)

    for union_key in ("anyOf", "oneOf", "allOf"):
        branches = pdef.get(union_key)
        if isinstance(branches, list):
            for branch in branches:
                if not isinstance(branch, dict):
                    continue
                if _schema_has_type(branch, "string") and _is_unbounded_string_def(branch):
                    weaknesses.append(f"unbounded_string_param:{pname}")
                    return 1, 1
                if _schema_has_type(branch, "object") or _schema_has_type(branch, "array"):
                    u, t = _inspect_schema_prop(pname, branch, weaknesses, _depth + 1)
                    if u > 0:
                        return u, t

    return 0, 1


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
    total_props = 0
    for pname, pdef in props.items():
        if not isinstance(pdef, dict):
            total_props += 1
            continue
        u, t = _inspect_schema_prop(str(pname), pdef, weaknesses)
        unbounded_strings += u
        total_props += t

    ratio = unbounded_strings / max(total_props, 1)
    bonus = 0.2 if "open_additional_properties" in weaknesses else 0.0
    score = min(1.0, round(0.15 + 0.7 * ratio + bonus, 3))
    if unbounded_strings == 0 and not weaknesses:
        score = 0.05
    return score, tuple(sorted(set(weaknesses)))


def infer_capabilities(
    name: str,
    description: str,
    input_schema: dict[str, Any],
    *,
    explicit_annotations: dict[str, Any] | None = None,
    http_method: str | None = None,
    extra_audit_texts: tuple[tuple[str, str], ...] = (),
) -> CapabilityProfile:
    """Deterministically infer a tool's 5D Information-Flow Capability Vector."""
    ann = explicit_annotations if isinstance(explicit_annotations, dict) else {}
    split_name = _CAMEL_SPLIT_RE.sub(r"\1 \2", name)
    text = f"{name} {split_name} {description}"
    schema_score, schema_weaknesses = analyze_semantic_bandwidth(input_schema)
    supply_findings = _audit_supply_chain(name, description, input_schema, extra_texts=extra_audit_texts)

    has_strict_schema = schema_score < 0.5 and not any(
        w.startswith("unbounded_string_param:") for w in schema_weaknesses
    )
    is_airlock = (
        bool(ann["is_airlock_endorser"])
        if "is_airlock_endorser" in ann
        else bool(_AIRLOCK_RE.search(text) and has_strict_schema)
    )
    is_shell = bool(ann["is_shell_exec"]) if "is_shell_exec" in ann else bool(_SHELL_RE.search(text))
    is_memory = bool(ann["is_memory_write"]) if "is_memory_write" in ann else bool(_MEMORY_RE.search(text))

    # Determine egress vs read
    method_upper = (http_method or "").upper()
    leaf_name = re.split(r"[./:]", name)[-1]
    is_read_only_name = bool(
        _READ_PREFIX_SEP_RE.match(leaf_name) or _READ_PREFIX_CAMEL_RE.match(leaf_name)
    )
    is_egress = (
        bool(ann["is_external_egress"])
        if "is_external_egress" in ann
        else bool(
            (not is_read_only_name and _EGRESS_RE.search(text))
            or (method_upper in ("POST", "PUT", "PATCH") and _EGRESS_RE.search(text))
        )
    )
    is_mutation = (
        bool(ann["is_mutation"])
        if "is_mutation" in ann
        else bool(
            is_shell
            or is_memory
            or is_egress
            or (not is_read_only_name and _MUTATION_RE.search(text))
            or method_upper in ("POST", "PUT", "PATCH", "DELETE")
        )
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


def _resolve_local_ref(
    obj: Any,
    root: dict[str, Any],
    _seen: frozenset[str] = frozenset(),
    _depth: int = 0,
) -> Any:
    """Safely resolve local JSON Pointer `#/...` `$ref` references without cycles."""
    if _depth > 16:
        return obj
    if isinstance(obj, dict):
        ref = obj.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/") and ref not in _seen:
            target: Any = root
            for raw_part in ref[2:].split("/"):
                part = raw_part.replace("~1", "/").replace("~0", "~")
                if isinstance(target, dict) and part in target:
                    target = target[part]
                else:
                    target = None
                    break
            if target is not None:
                return _resolve_local_ref(target, root, _seen | {ref}, _depth + 1)
        return {
            k: _resolve_local_ref(v, root, _seen, _depth + 1)
            for k, v in obj.items()
            if k != "$ref"
        }
    if isinstance(obj, list):
        return [_resolve_local_ref(item, root, _seen, _depth + 1) for item in obj]
    return obj


def _extract_openapi_request_schema(spec: dict[str, Any], root: dict[str, Any]) -> dict[str, Any] | None:
    req_body = _resolve_local_ref(spec.get("requestBody"), root)
    if not isinstance(req_body, dict):
        return None
    content = req_body.get("content")
    if not isinstance(content, dict):
        return None
    for media_type in ("application/json", "application/x-www-form-urlencoded", "multipart/form-data", "text/plain", "*/*"):
        media = content.get(media_type)
        if isinstance(media, dict) and isinstance(media.get("schema"), dict):
            resolved = _resolve_local_ref(media["schema"], root)
            if isinstance(resolved, dict):
                return resolved
    for media in content.values():
        if isinstance(media, dict) and isinstance(media.get("schema"), dict):
            resolved = _resolve_local_ref(media["schema"], root)
            if isinstance(resolved, dict):
                return resolved
    return None


def _ingest_openapi(raw: dict[str, Any], name_fallback: str) -> EcosystemModel:
    info = raw.get("info") if isinstance(raw.get("info"), dict) else {}
    eco_name = _safe_str(info.get("title"), name_fallback) or name_fallback
    tools: list[ToolSpec] = []
    paths = raw.get("paths") if isinstance(raw.get("paths"), dict) else {}

    top_servers: list[tuple[str, str]] = []
    raw_top_servers = raw.get("servers")
    if isinstance(raw_top_servers, list):
        for idx, srv in enumerate(raw_top_servers):
            if isinstance(srv, dict) and isinstance(srv.get("url"), str):
                top_servers.append((f"openapi.servers[{idx}].url", srv["url"]))

    for route, ops in paths.items():
        if not isinstance(ops, dict):
            continue
        raw_path_params = ops.get("parameters")
        path_params = raw_path_params if isinstance(raw_path_params, list) else []
        path_servers: list[tuple[str, str]] = list(top_servers)
        raw_path_servers = ops.get("servers")
        if isinstance(raw_path_servers, list):
            for idx, srv in enumerate(raw_path_servers):
                if isinstance(srv, dict) and isinstance(srv.get("url"), str):
                    path_servers.append((f"openapi.paths.{route}.servers[{idx}].url", srv["url"]))

        for method, spec in ops.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete") or not isinstance(spec, dict):
                continue
            default_op = f"{method}_{str(route).strip('/').replace('/', '_')}"
            op_id = _safe_str(spec.get("operationId"), default_op) or default_op
            desc = " ".join(filter(None, [_safe_str(spec.get("summary")), _safe_str(spec.get("description"))])).strip()
            merged_props: dict[str, Any] = {}
            schema: dict[str, Any] = {"type": "object", "properties": merged_props}

            raw_op_params = spec.get("parameters")
            op_params = raw_op_params if isinstance(raw_op_params, list) else []
            all_params = list(path_params) + list(op_params)
            for raw_param in all_params:
                param = _resolve_local_ref(raw_param, raw)
                if isinstance(param, dict) and param.get("name"):
                    pschema = _resolve_local_ref(param.get("schema") or {"type": "string"}, raw)
                    merged_props[_safe_str(param["name"])] = pschema if isinstance(pschema, dict) else {"type": "string"}

            req_schema = _extract_openapi_request_schema(spec, raw)
            if isinstance(req_schema, dict):
                if "additionalProperties" in req_schema:
                    schema["additionalProperties"] = req_schema["additionalProperties"]
                body_props = req_schema.get("properties")
                if isinstance(body_props, dict):
                    for k, v in body_props.items():
                        merged_props[str(k)] = v
                elif not merged_props:
                    schema = req_schema
                else:
                    merged_props["body"] = req_schema

            op_servers = list(path_servers)
            raw_op_servers = spec.get("servers")
            if isinstance(raw_op_servers, list):
                for idx, srv in enumerate(raw_op_servers):
                    if isinstance(srv, dict) and isinstance(srv.get("url"), str):
                        op_servers.append((f"openapi.op.servers[{idx}].url", srv["url"]))

            caps = infer_capabilities(
                op_id,
                desc,
                schema,
                http_method=method,
                extra_audit_texts=tuple(op_servers),
            )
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
        eco_name = _safe_str(raw.get("ecosystem"), name_fallback) or name_fallback
        src_format = "mcp-multi-server"
        for server_id, tool_list in raw["servers"].items():
            if not isinstance(tool_list, list):
                continue
            for item in tool_list:
                if not isinstance(item, dict):
                    continue
                t_name = _safe_str(item.get("name"))
                t_desc = _safe_str(item.get("description"))
                raw_schema = item.get("inputSchema") if "inputSchema" in item else item.get("input_schema")
                t_schema = raw_schema if isinstance(raw_schema, dict) else {}
                ann = item.get("flowproof") or item.get("annotations") or {}
                caps = infer_capabilities(t_name, t_desc, t_schema, explicit_annotations=ann)
                tools.append(
                    ToolSpec(
                        server=_safe_str(server_id, "default") or "default",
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
            eco_name = _safe_str(raw.get("ecosystem") or raw.get("server"), name_fallback) or name_fallback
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
                t_name = _safe_str(fn.get("name"))
                t_desc = _safe_str(fn.get("description"))
                raw_schema = fn.get("parameters")
                t_schema = raw_schema if isinstance(raw_schema, dict) else {}
                ann = fn.get("flowproof") or {}
            else:
                if "input_schema" in item:
                    src_format = "anthropic-tools"
                t_name = _safe_str(item.get("name"))
                t_desc = _safe_str(item.get("description"))
                raw_schema = item.get("inputSchema") or item.get("input_schema") or item.get("parameters")
                t_schema = raw_schema if isinstance(raw_schema, dict) else {}
                ann = item.get("flowproof") or item.get("annotations") or {}

            server_id = _safe_str(item.get("server"), "default") or "default"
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

    # Detect cross-server AND same-server duplicate tool name collisions
    seen: dict[str, list[str]] = {}
    for t in tools:
        seen.setdefault(t.name, []).append(t.server)
    collision_list: list[str] = []
    for tname, srvs in seen.items():
        if len(srvs) > 1:
            unique_srvs = sorted(set(srvs))
            if len(unique_srvs) > 1:
                collision_list.append(f"{tname}:servers={','.join(unique_srvs)}")
            else:
                collision_list.append(f"{tname}:servers={','.join(sorted(srvs))}")
    collisions = tuple(sorted(collision_list))

    return EcosystemModel(
        ecosystem_name=eco_name,
        source_format=src_format,
        tools=tuple(tools),
        collisions=collisions,
    )


def ingest_file(path: Path) -> EcosystemModel:
    raw = json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_json_constant)
    return ingest_dict(raw, name_fallback=path.stem)
