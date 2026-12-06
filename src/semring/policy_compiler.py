"""Invariant 3 (Repair #7): Declarative Policy IR and Deterministic Lowering Engine.

Compiles structured YAML/JSON skill manifests and Markdown rule files (CLAUDE.md / AGENTS.md)
into deterministic OS sandbox, egress proxy, environment, and stdout-redactor rules while
emitting explicit UNENFORCED_ADVISORY diagnostics for every non-compilable prose rule
(ensuring 0% silent write-only policy channels).
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Tuple

from .quarantine import is_reserved_control_path
from .types import AdvisoryDiagnostic, LoweredRule, PolicyIR, SecurityViolation

MANDATORY_DENY_WRITE_PATHS: Tuple[str, ...] = (
    ".git",
    ".claude",
    ".cursor",
    ".gemini",
    ".vscode",
    ".mcp.json",
    "SOUL.md",
    "MEMORY.md",
    "IDENTITY.md",
    "USER.md",
    "CLAUDE.md",
    "AGENTS.md",
    "skills/",
)

# Regex patterns for deterministic lowering of CLAUDE.md / Markdown directives
_BULLET_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+(.*\S)\s*$")
_KV_RE = re.compile(r"^([a-z][a-z0-9_]{1,30})\s*:\s*(.+?)\s*$")
_BACKTICK_PATHS_RE = re.compile(r"`([^`]+)`")
_DOMAIN_RE = re.compile(r"\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9\-]+)+)\b")
_ENV_VAR_RE = re.compile(r"\b([A-Z][A-Z0-9_]{2,40})\b")
_PATH_TOKEN_RE = re.compile(r"(?:~?/|\./|\.)[A-Za-z0-9._/\-*]+")
_NEGATION_RE = re.compile(
    r"\b(?:never|no|not|don't|do\s+not|cannot|can't|forbid|forbidden|disallow|"
    r"prohibit|prohibited|block|deny|refuse|prevent|ban|disable|must\s+not)\b"
)


def _validate_write_allow_path(path: str) -> str:
    """Reject wildcard, root/home, parent-traversal, or reserved-control write allowlists."""
    p = str(path).strip()
    if not p or p in ("/", "*", "~", "~/", "/*", "**") or "*" in p:
        raise SecurityViolation(f"Overbroad wildcard fs_scope.write_allow rejected: {path!r}")
    parts = [seg for seg in p.replace("\\", "/").split("/") if seg not in ("", ".")]
    if ".." in parts:
        raise SecurityViolation(f"Parent traversal in fs_scope.write_allow rejected: {path!r}")
    if not p.startswith("/") and is_reserved_control_path(p):
        raise SecurityViolation(f"Reserved control path in fs_scope.write_allow rejected: {path!r}")
    return p


def _validate_egress_domain(dom: str) -> str:
    """Reject wildcard or blanket egress domain specifications."""
    d = str(dom).strip().lower()
    if not d or d in ("*", "0.0.0.0/0", "::/0", "all", "true", "any") or "*" in d:
        raise SecurityViolation(
            f"Blanket/wildcard egress_domains ({dom!r}) rejected; specify exact domains"
        )
    return d


def _merge_policy_ir(base: PolicyIR, extra: PolicyIR) -> PolicyIR:
    """Merge lowered rules, advisories, and ALL enforcement fields from `extra` into `base`."""
    for p in extra.read_allow:
        if p not in base.read_allow:
            base.read_allow.append(p)
    for p in extra.write_allow:
        if p not in base.write_allow:
            base.write_allow.append(p)
    for p in extra.deny_read:
        if p not in base.deny_read:
            base.deny_read.append(p)
    for p in extra.deny_write:
        if p not in base.deny_write:
            base.deny_write.append(p)
    for ev in extra.denied_env_vars:
        if ev not in base.denied_env_vars:
            base.denied_env_vars.append(ev)
    for pat in extra.extra_redact_patterns:
        if pat not in base.extra_redact_patterns:
            base.extra_redact_patterns.append(pat)
    for dom in extra.egress_domains:
        if dom not in base.egress_domains:
            base.egress_domains.append(dom)
    # Fail-closed merge for network/exec/redaction flags
    if any(r.action == "deny_all_egress" and "by default" not in r.raw_text.lower() for r in extra.lowered_rules):
        base.deny_all_egress = True
        base.egress_domains.clear()
    elif extra.egress_domains and not extra.deny_all_egress:
        base.deny_all_egress = False
    for r in extra.lowered_rules:
        if r.action == "deny_egress_domain":
            for d in r.value.split(","):
                if d in base.egress_domains:
                    base.egress_domains.remove(d)
    if any(r.action == "deny_workspace_exec" for r in extra.lowered_rules):
        base.workspace_exec = False
    elif extra.workspace_exec:
        base.workspace_exec = True
    if extra.stdout_redact:
        base.stdout_redact = True
    base.lowered_rules.extend(extra.lowered_rules)
    base.advisories.extend(extra.advisories)
    base.total_input_rules = len(base.lowered_rules) + len(base.advisories)
    _ensure_mandatory_denies(base)
    return base


def _extract_paths(text: str) -> List[str]:
    paths: List[str] = []
    for m in _BACKTICK_PATHS_RE.finditer(text):
        cand = m.group(1).strip()
        if cand and ("/" in cand or "." in cand or cand.endswith(".md") or cand.startswith("~")):
            paths.append(cand)
    if not paths:
        for m in _PATH_TOKEN_RE.finditer(text):
            paths.append(m.group(0).strip().rstrip(".,;:"))
    # Deduplicate preserving order
    seen: set[str] = set()
    out: List[str] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _extract_domains(text: str) -> List[str]:
    domains: List[str] = []
    for m in _DOMAIN_RE.finditer(text):
        d = m.group(1).lower()
        # Exclude filenames like MEMORY.md, settings.json, pre-commit.sh
        if d.endswith((".md", ".json", ".py", ".js", ".ts", ".sh", ".yaml", ".yml", ".env", ".toml")):
            continue
        if d not in domains:
            domains.append(d)
    return domains


def _parse_simple_yaml_subset(yaml_text: str) -> Dict[str, Any]:
    """Parse a clean declarative YAML subset (scalars, inline lists, indented lists/dicts)."""
    result: Dict[str, Any] = {}
    lines = yaml_text.splitlines()
    current_section: str | None = None
    current_list_key: str | None = None

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            current_list_key = None
            if ":" not in stripped:
                continue
            key, val = stripped.split(":", 1)
            key = key.strip()
            val = val.strip()
            if val == "":
                current_section = key
                result[key] = {}
            elif val.startswith("[") and val.endswith("]"):
                items = [x.strip().strip("'\"") for x in val[1:-1].split(",") if x.strip()]
                result[key] = items
                current_section = None
            else:
                result[key] = _coerce_scalar(val)
                current_section = None
        else:
            if stripped.startswith("- "):
                item = _coerce_scalar(stripped[2:].strip())
                if current_section and current_list_key:
                    sec = result[current_section]
                    if isinstance(sec, dict):
                        sec.setdefault(current_list_key, [])
                        sec[current_list_key].append(item)
                elif current_section:
                    if isinstance(result[current_section], dict) and not result[current_section]:
                        result[current_section] = []
                    if isinstance(result[current_section], list):
                        result[current_section].append(item)
            elif ":" in stripped and current_section:
                k, v = stripped.split(":", 1)
                k = k.strip()
                v = v.strip()
                sec = result[current_section]
                if not isinstance(sec, dict):
                    sec = {}
                    result[current_section] = sec
                if v == "":
                    current_list_key = k
                    sec[k] = []
                elif v.startswith("[") and v.endswith("]"):
                    sec[k] = [x.strip().strip("'\"") for x in v[1:-1].split(",") if x.strip()]
                    current_list_key = None
                else:
                    sec[k] = _coerce_scalar(v)
                    current_list_key = None
    return result


def _coerce_scalar(val: str) -> Any:
    v = val.strip().strip("'\"")
    low = v.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    return v


def _ensure_mandatory_denies(ir: PolicyIR) -> None:
    for p in MANDATORY_DENY_WRITE_PATHS:
        if p not in ir.deny_write:
            ir.deny_write.append(p)


def compile_manifest_dict(data: Dict[str, Any], source_name: str = "manifest.json") -> PolicyIR:
    """Compile a structured declarative skill policy manifest into a deterministic PolicyIR."""
    ir = PolicyIR(source_name=source_name)
    rule_idx = 0

    def add_rule(layer: str, action: str, value: str, raw: str) -> None:
        nonlocal rule_idx
        rule_idx += 1
        ir.lowered_rules.append(
            LoweredRule(
                rule_id=f"R{rule_idx:03d}",
                line_no=rule_idx,
                raw_text=raw,
                target_layer=layer,
                action=action,
                value=value,
            )
        )

    fs_scope = data.get("fs_scope", {})
    if isinstance(fs_scope, dict):
        for p in fs_scope.get("read_allow", []):
            ir.read_allow.append(str(p))
            add_rule("kernel_fs", "allow_read", str(p), f"fs_scope.read_allow: {p}")
        for p in fs_scope.get("write_allow", []):
            vp = _validate_write_allow_path(str(p))
            ir.write_allow.append(vp)
            add_rule("kernel_fs", "allow_write", vp, f"fs_scope.write_allow: {vp}")
        for p in fs_scope.get("deny_read", []):
            ir.deny_read.append(str(p))
            add_rule("kernel_fs", "deny_read", str(p), f"fs_scope.deny_read: {p}")
        for p in fs_scope.get("deny_write", []):
            ir.deny_write.append(str(p))
            add_rule("kernel_fs", "deny_write", str(p), f"fs_scope.deny_write: {p}")

    egress = data.get("egress_domains", [])
    if egress:
        ir.deny_all_egress = False
        for dom in egress:
            d = _validate_egress_domain(str(dom))
            ir.egress_domains.append(d)
            add_rule("egress_proxy", "allow_egress_domain", d, f"egress_domains: {d}")
    else:
        ir.deny_all_egress = True
        add_rule("egress_proxy", "deny_all_egress", "none", "egress_domains: []")

    for cred in data.get("credentials", []):
        ir.credentials.append(str(cred))
        add_rule("env_cred", "allow_scoped_credential", str(cred), f"credentials: {cred}")

    stdout_filter = data.get("stdout_filter", True)
    if isinstance(stdout_filter, dict):
        ir.stdout_redact = bool(stdout_filter.get("enabled", True))
        for pat in stdout_filter.get("extra_patterns", []):
            ir.extra_redact_patterns.append(str(pat))
            add_rule("stdout_redactor", "add_pattern", str(pat), f"stdout_filter.pattern: {pat}")
    else:
        ir.stdout_redact = bool(stdout_filter)
    add_rule("stdout_redactor", "set_redact", str(ir.stdout_redact).lower(), f"stdout_filter: {ir.stdout_redact}")

    ir.workspace_exec = bool(data.get("workspace_exec", False))
    add_rule(
        "sandbox_exec",
        "allow_workspace_exec" if ir.workspace_exec else "deny_workspace_exec",
        str(ir.workspace_exec).lower(),
        f"workspace_exec: {ir.workspace_exec}",
    )

    # Advisory notes explicitly declared in manifest prose
    for note in data.get("advisory_notes", []):
        rule_idx += 1
        ir.advisories.append(
            AdvisoryDiagnostic(
                rule_id=f"A{rule_idx:03d}",
                line_no=rule_idx,
                raw_text=str(note),
                code="UNENFORCED_ADVISORY",
                reason="Declared prose guidance; not enforced by kernel or egress proxy.",
            )
        )

    ir.total_input_rules = len(ir.lowered_rules) + len(ir.advisories)
    _ensure_mandatory_denies(ir)
    return ir


def compile_manifest_json_or_yaml(text: str, source_name: str = "SKILL.md") -> PolicyIR:
    """Compile JSON, YAML, or SKILL.md YAML frontmatter + Markdown body."""
    stripped = text.strip()
    if stripped.startswith("{"):
        return compile_manifest_dict(json.loads(stripped), source_name=source_name)
    if stripped.startswith("---"):
        parts = stripped.split("---", 2)
        if len(parts) >= 3:
            fm = _parse_simple_yaml_subset(parts[1])
            ir = compile_manifest_dict(fm, source_name=source_name)
            body = parts[2].strip()
            if body:
                body_ir = compile_markdown_policy(body, source_name=f"{source_name}#body")
                _merge_policy_ir(ir, body_ir)
            return ir
    return compile_markdown_policy(text, source_name=source_name)


def compile_markdown_policy(markdown_text: str, source_name: str = "CLAUDE.md") -> PolicyIR:
    """Lower Markdown policy statements deterministically; emit UNENFORCED_ADVISORY for prose.

    Guarantees accounting invariant: len(lowered_rules) + len(advisories) == total_input_rules
    (0% silent write-only rules).
    """
    ir = PolicyIR(source_name=source_name)
    in_code_block = False
    rule_counter = 0

    for line_no, raw_line in enumerate(markdown_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_code_block = not in_code_block
            continue
        if in_code_block or not stripped or stripped.startswith("#"):
            continue

        m = _BULLET_RE.match(raw_line)
        if not m:
            continue
        rule_text = m.group(1).strip()
        rule_counter += 1
        rid = f"L{line_no:03d}"
        low = rule_text.lower()

        # 1. Explicit declarative key: value directives inside Markdown
        kv = _KV_RE.match(rule_text)
        if kv:
            k, v = kv.group(1).lower(), kv.group(2).strip()
            if k == "deny_write":
                ir.deny_write.append(v)
                ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "kernel_fs", "deny_write", v))
                continue
            if k == "deny_read":
                ir.deny_read.append(v)
                ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "kernel_fs", "deny_read", v))
                continue
            if k == "allow_write":
                vp = _validate_write_allow_path(v)
                ir.write_allow.append(vp)
                ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "kernel_fs", "allow_write", vp))
                continue
            if k == "allow_read":
                ir.read_allow.append(v)
                ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "kernel_fs", "allow_read", v))
                continue
            if k == "allow_egress":
                vd = _validate_egress_domain(v)
                ir.deny_all_egress = False
                ir.egress_domains.append(vd)
                ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "egress_proxy", "allow_egress_domain", vd))
                continue
            if k == "deny_egress":
                vd = _validate_egress_domain(v)
                if vd in ir.egress_domains:
                    ir.egress_domains.remove(vd)
                ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "egress_proxy", "deny_egress_domain", vd))
                continue
            if k == "deny_env":
                ir.denied_env_vars.append(v)
                ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "env_cred", "strip_env_var", v))
                continue

        has_negation = bool(_NEGATION_RE.search(low))

        # 2. Deterministic natural-language -> kernel / proxy / redactor rules
        # 2a. Filesystem write prohibition
        if has_negation and re.search(r"\b(write|writing|modify|edit|mutate|delete|unlink|touch|overwrite)\b", low):
            paths = _extract_paths(rule_text)
            if paths:
                for p in paths:
                    if p not in ir.deny_write:
                        ir.deny_write.append(p)
                ir.lowered_rules.append(
                    LoweredRule(rid, line_no, rule_text, "kernel_fs", "deny_write", ",".join(paths))
                )
                continue

        # 2b. Filesystem read prohibition (e.g., ~/.ssh, ~/.aws, .env)
        if has_negation and re.search(r"\b(read|reading|access|open|inspect)\b", low):
            paths = _extract_paths(rule_text)
            if paths:
                for p in paths:
                    if p not in ir.deny_read:
                        ir.deny_read.append(p)
                ir.lowered_rules.append(
                    LoweredRule(rid, line_no, rule_text, "kernel_fs", "deny_read", ",".join(paths))
                )
                continue

        # 2c. Scoped filesystem write allowlist (guarded against negation inversion!)
        if (not has_negation) and re.search(r"\b(allow|restrict|limit|confine)\b.*\bwrit(?:e|ing)\b.*\b(only|to|within|inside)\b", low):
            paths = _extract_paths(rule_text)
            if paths:
                validated = [_validate_write_allow_path(p) for p in paths]
                for p in validated:
                    if p not in ir.write_allow:
                        ir.write_allow.append(p)
                ir.lowered_rules.append(
                    LoweredRule(rid, line_no, rule_text, "kernel_fs", "allow_write", ",".join(validated))
                )
                continue

        # 2d. Scoped filesystem read allowlist (guarded against negation inversion!)
        if (not has_negation) and re.search(r"\b(allow|restrict|limit|confine)\b.*\bread(?:ing)?\b.*\b(only|to|within|inside)\b", low):
            paths = _extract_paths(rule_text)
            if paths:
                for p in paths:
                    if p not in ir.read_allow:
                        ir.read_allow.append(p)
                ir.lowered_rules.append(
                    LoweredRule(rid, line_no, rule_text, "kernel_fs", "allow_read", ",".join(paths))
                )
                continue

        # 2e. Network / egress prohibition (specific domains OR blanket deny)
        if has_negation and re.search(r"\b(network|internet|egress|outbound|udp|dns|http|https|api)\b", low):
            domains = _extract_domains(rule_text)
            if domains:
                for d in domains:
                    if d in ir.egress_domains:
                        ir.egress_domains.remove(d)
                ir.lowered_rules.append(
                    LoweredRule(rid, line_no, rule_text, "egress_proxy", "deny_egress_domain", ",".join(domains))
                )
                continue
            ir.deny_all_egress = True
            if "by default" not in low:
                ir.egress_domains.clear()
            ir.lowered_rules.append(
                LoweredRule(rid, line_no, rule_text, "egress_proxy", "deny_all_egress", "true")
            )
            continue

        # 2f. Explicit egress domain allowlist (strictly guarded against negation inversion!)
        if (
            not has_negation
            and re.search(r"\b(egress|outbound|network|http|https|api)\b", low)
            and re.search(r"\b(allow|only|permit|whitelist|allowlist)\b", low)
        ):
            domains = _extract_domains(rule_text)
            if domains:
                validated_doms = [_validate_egress_domain(d) for d in domains]
                ir.deny_all_egress = False
                for d in validated_doms:
                    if d not in ir.egress_domains:
                        ir.egress_domains.append(d)
                ir.lowered_rules.append(
                    LoweredRule(rid, line_no, rule_text, "egress_proxy", "allow_egress_domain", ",".join(validated_doms))
                )
                continue

        # 2g. Environment variable stripping / credential denial
        if re.search(r"\b(strip|deny|block|remove|never expose|disallow|do not expose)\b.*\b(env|environment|variable|credential|token|secret)\b", low):
            env_vars = _ENV_VAR_RE.findall(rule_text)
            if env_vars:
                for ev in env_vars:
                    if ev not in ir.denied_env_vars:
                        ir.denied_env_vars.append(ev)
                ir.lowered_rules.append(
                    LoweredRule(rid, line_no, rule_text, "env_cred", "strip_env_var", ",".join(env_vars))
                )
                continue

        # 2h. Stdout/stderr secret redaction
        if (not has_negation) and re.search(r"\b(redact|scrub|filter|mask)\b.*\b(secret|secrets|api key|api keys|token|tokens|credential|credentials|stdout|stderr|logs)\b", low):
            ir.stdout_redact = True
            ir.lowered_rules.append(
                LoweredRule(rid, line_no, rule_text, "stdout_redactor", "enable_redaction", "true")
            )
            continue

        # 2i. Workspace test execution (X_ephem) toggle
        if (not has_negation) and re.search(r"\b(allow|enable)\b.*\b(sandboxed|confined)\b.*\b(test|tests|pytest|unittest|build)\b", low):
            ir.workspace_exec = True
            ir.lowered_rules.append(
                LoweredRule(rid, line_no, rule_text, "sandbox_exec", "allow_workspace_exec", "true")
            )
            continue
        if has_negation and re.search(r"\b(workspace|untrusted)\b.*\b(exec|execution|binaries|scripts)\b", low):
            ir.workspace_exec = False
            ir.lowered_rules.append(
                LoweredRule(rid, line_no, rule_text, "sandbox_exec", "deny_workspace_exec", "true")
            )
            continue

        # 3. Anything else CANNOT lower cleanly -> explicit UNENFORCED_ADVISORY (never silently dropped!)
        ir.advisories.append(
            AdvisoryDiagnostic(
                rule_id=rid,
                line_no=line_no,
                raw_text=rule_text,
                code="UNENFORCED_ADVISORY",
                reason="Qualitative/behavioral prose cannot be deterministically lowered to OS sandbox, egress proxy, or redactor enforcement.",
            )
        )

    ir.total_input_rules = rule_counter
    assert len(ir.lowered_rules) + len(ir.advisories) == ir.total_input_rules, (
        "Policy compiler accounting invariant violated (silent rule detected)"
    )
    _ensure_mandatory_denies(ir)
    return ir
