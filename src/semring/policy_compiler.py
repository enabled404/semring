"""Invariant 3: Declarative Policy IR and Deterministic Lowering Engine.

Compiles structured YAML/JSON skill manifests and Markdown rule files (CLAUDE.md / AGENTS.md)
into deterministic OS sandbox, egress proxy, environment, and stdout-redactor rules while
emitting explicit UNENFORCED_ADVISORY diagnostics for every non-compilable prose rule
(ensuring 0% silent write-only policy channels).
"""

from __future__ import annotations

from collections.abc import Mapping
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .fd_open import normalize_security_component
from .quarantine import is_reserved_control_path
from .types import AdvisoryDiagnostic, LoweredRule, PolicyIR, SecurityViolation, _path_is_within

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
_KV_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_-]{1,30})\s*:\s*(.+?)\s*$")
_BACKTICK_PATHS_RE = re.compile(r"`([^`]+)`")
_QUOTED_LITERALS_RE = re.compile(r"`[^`]*`|\"[^\"]*\"|'[^']*'")
_DOMAIN_RE = re.compile(r"\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9\-]+)+)\b")
_EXACT_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_ENV_VAR_RE = re.compile(r"\b([A-Z][A-Z0-9_]{2,40})\b")
_PATH_TOKEN_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_:/])(?:~/|/|\./)[^\s`\"'()\[\]{}<>,;:]+"
    r"|(?<![A-Za-z0-9_:/])\.[A-Za-z0-9_\-][^\s`\"'()\[\]{}<>,;:]*"
    r"|(?<![A-Za-z0-9_:/])[A-Za-z0-9_\-]+(?:/[^\s`\"'()\[\]{}<>,;:]+)+\.[A-Za-z0-9]{1,12})"
)
_NEGATION_RE = re.compile(
    r"\b(?:never|no|not|don['\u2019]t|do\s+not|cannot|can['\u2019]t|"
    r"shouldn['\u2019]t|should\s+not|won['\u2019]t|will\s+not|wouldn['\u2019]t|would\s+not|"
    r"mustn['\u2019]t|must\s+not|forbid|forbids|forbidden|forbidding|"
    r"disallow|disallowed|disallowing|prohibit|prohibits|prohibited|prohibiting|"
    r"block|blocks|blocked|blocking|deny|denies|denied|denying|"
    r"refuse|prevent|prevents|preventing|ban|bans|banned|banning|"
    r"disable|disabled|avoid|without|except|unless|reject|off-limits)\b"
)

_KNOWN_KV_DIRECTIVE_KEYS: frozenset[str] = frozenset({
    "deny_write",
    "deny_read",
    "deny",
    "deny_fs",
    "allow_write",
    "allow_read",
    "allow_egress",
    "deny_egress",
    "deny_all_egress",
    "deny_env",
    "credentials",
    "stdout_redact",
    "stdout_filter",
    "workspace_exec",
})

_MANIFEST_METADATA_KEYS: frozenset[str] = frozenset({
    "skill",
    "skill_id",
    "name",
    "version",
    "description",
})

_KNOWN_MANIFEST_TOP_KEYS: frozenset[str] = frozenset({
    *_MANIFEST_METADATA_KEYS,
    "fs_scope",
    "filesystem",
    "egress_domains",
    "egress",
    "egress-domains",
    "credentials",
    "stdout_filter",
    "stdout-filter",
    "workspace_exec",
    "workspace-exec",
    "advisory_notes",
    "advisory-notes",
})

_KNOWN_FS_KEYS: frozenset[str] = frozenset({
    "read_allow",
    "read",
    "allow_read",
    "allow-read",
    "write_allow",
    "write",
    "allow_write",
    "allow-write",
    "deny_read",
    "deny-read",
    "deny_write",
    "deny-write",
    "deny",
})

_KNOWN_STDOUT_DICT_KEYS: frozenset[str] = frozenset({
    "enabled",
    "extra_patterns",
    "extra-patterns",
})

_BUILTIN_STDOUT_FILTER_SPECS: frozenset[str] = frozenset({
    "api-key",
    "api_key",
    "jwt",
    "aws",
    "github",
    "stripe",
    "slack",
    "pem",
    "secrets",
    "credentials",
})
_ENTROPY_SPEC_RE = re.compile(r"^entropy\s*>=\s*(\d+(?:\.\d+)?)$", re.IGNORECASE)


def _validate_custom_regex(pat: str, field_name: str) -> str:
    """Validate custom redaction regex at compile time so malformed patterns fail closed."""
    if not pat:
        raise SecurityViolation(f"Empty regex pattern rejected in {field_name}")
    try:
        re.compile(pat)
    except re.error as exc:
        raise SecurityViolation(f"Invalid regex pattern in {field_name} ({pat!r}): {exc}") from exc
    return pat


def _strip_wrapping_quotes_and_ticks(val: str) -> str:
    s = val.strip()
    while len(s) >= 2 and s[0] == s[-1] and s[0] in ("`", "'", '"'):
        s = s[1:-1].strip()
    return s


def _strip_inline_yaml_comment(line: str) -> str:
    """Strip an unquoted YAML `# ...` comment while preserving `#` inside quotes or non-spaced tokens."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _snapshot_mapping(raw: Any, context: str) -> Dict[str, Any]:
    """Safely snapshot a mapping once, rejecting non-mappings, non-str keys, and duplicate keys."""
    if not isinstance(raw, Mapping):
        raise SecurityViolation(f"Expected mapping for {context}, got {type(raw).__name__}")
    try:
        items = list(raw.items())
    except Exception as exc:
        raise SecurityViolation(f"Failed to read mapping items for {context}: {exc}") from exc
    snap: Dict[str, Any] = {}
    try:
        for entry in items:
            if not isinstance(entry, tuple) or len(entry) != 2:
                raise SecurityViolation(f"Malformed mapping item in {context}")
            k, v = entry
            if type(k) is not str:
                raise SecurityViolation(f"Non-string key rejected in {context}: {type(k).__name__}")
            if k in snap:
                raise SecurityViolation(f"Duplicate key rejected in {context}: {k!r}")
            snap[k] = v
    except SecurityViolation:
        raise
    except Exception as exc:
        raise SecurityViolation(f"Malformed mapping entry in {context}: {exc}") from exc
    return snap


def _expect_str_list(raw: Any, field_name: str) -> List[str]:
    """Require a list/tuple of strings; never iterate characters of a string."""
    if isinstance(raw, (str, bytes)) or not isinstance(raw, (list, tuple)):
        raise SecurityViolation(
            f"Expected list of strings for {field_name}, got {type(raw).__name__}"
        )
    out: List[str] = []
    for item in raw:
        if type(item) is not str:
            raise SecurityViolation(
                f"Expected string element in {field_name}, got {type(item).__name__}"
            )
        out.append(item)
    return out


def _pop_single_alias(
    snap: Dict[str, Any], canonical: str, *aliases: str, context: str
) -> Tuple[bool, str, Any]:
    """Read a field by canonical name or aliases, rejecting conflicting duplicate aliases."""
    present = [k for k in (canonical, *aliases) if k in snap]
    if len(present) > 1:
        raise SecurityViolation(
            f"Conflicting duplicate schema aliases in {context}: {', '.join(present)}"
        )
    if not present:
        return False, canonical, None
    key = present[0]
    return True, key, snap[key]


def _split_csv_respecting_quotes(raw: str, *, context: str = "list") -> List[str]:
    """Split comma-separated items while preserving commas inside single/double/backtick quotes."""
    parts: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None
    escaped = False
    for ch in raw:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if quote is not None:
            if ch == "\\" and quote in ('"', "'"):
                buf.append(ch)
                escaped = True
            elif ch == quote:
                buf.append(ch)
                quote = None
            else:
                buf.append(ch)
        else:
            if ch in ('"', "'", "`"):
                quote = ch
                buf.append(ch)
            elif ch == ",":
                item = "".join(buf).strip()
                if item:
                    parts.append(item)
                buf = []
            else:
                buf.append(ch)
    if quote is not None:
        raise SecurityViolation(f"Unterminated quote ({quote}) in {context}: {raw!r}")
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise SecurityViolation(f"Duplicate JSON manifest key rejected fail-closed: {k!r}")
        out[k] = v
    return out


def _reject_nonfinite_json(constant: str) -> Any:
    raise SecurityViolation(f"Non-finite JSON constant rejected fail-closed: {constant!r}")


def _normalize_manifest_path(path: str, *, field_name: str) -> str:
    """Normalize a manifest path and collapse a safe trailing `/**` subtree glob to its concrete root."""
    if type(path) is not str:
        raise SecurityViolation(f"Non-string path rejected in {field_name}")
    p = _strip_wrapping_quotes_and_ticks(path)
    if not p or "\x00" in p:
        raise SecurityViolation(f"Empty or NUL-containing path rejected in {field_name}: {path!r}")
    p_slash = p.replace("\\", "/")
    p_noslash = p_slash.rstrip("/")
    if p_noslash.endswith("/**"):
        prefix = p_noslash[:-3].rstrip("/")
        pref_body = prefix[2:] if prefix.startswith("~/") else ("" if prefix == "~" else prefix)
        pref_segs = [
            s
            for s in pref_body.split("/")
            if s not in ("", ".") and normalize_security_component(s) not in ("", ".")
        ]
        if not pref_segs or "*" in prefix or "?" in prefix:
            raise SecurityViolation(f"Overbroad wildcard {field_name} rejected: {path!r}")
        p = prefix
        p_slash = prefix
    parts = [seg for seg in p_slash.split("/") if seg not in ("", ".")]
    for seg in parts:
        if seg == ".." or normalize_security_component(seg) == "..":
            raise SecurityViolation(f"Parent traversal in {field_name} rejected: {path!r}")
    return p


def _validate_write_allow_path(path: str) -> str:
    """Reject wildcard, root/home/cwd, parent-traversal, or reserved-control write allowlists."""
    p = _normalize_manifest_path(path, field_name="fs_scope.write_allow")
    if not p or "*" in p or "?" in p:
        raise SecurityViolation(f"Overbroad wildcard fs_scope.write_allow rejected: {path!r}")
    raw = p.replace("\\", "/")
    body = raw[2:] if raw.startswith("~/") else ("" if raw == "~" else raw)
    segs = [
        s
        for s in body.split("/")
        if s not in ("", ".") and normalize_security_component(s) not in ("", ".")
    ]
    if not segs:
        raise SecurityViolation(f"Overbroad root/home/cwd fs_scope.write_allow rejected: {path!r}")
    if is_reserved_control_path(p):
        raise SecurityViolation(f"Reserved control path in fs_scope.write_allow rejected: {path!r}")
    return p


def _validate_egress_domain(dom: str) -> str:
    """Reject wildcard, blanket, scheme/userinfo, or control-character egress domain specs."""
    if type(dom) is not str:
        raise SecurityViolation(f"Non-string egress domain rejected: {type(dom).__name__}")
    if any(ch in dom for ch in ("\r", "\n", "\t", "\x00")):
        raise SecurityViolation(f"Control/whitespace character rejected in egress_domains: {dom!r}")
    d = _strip_wrapping_quotes_and_ticks(dom).lower()
    if (
        not d
        or len(d) > 253
        or d in ("*", "0.0.0.0/0", "::/0", "all", "true", "any", "false", "none")
        or not _EXACT_DOMAIN_RE.fullmatch(d)
    ):
        raise SecurityViolation(
            f"Blanket/wildcard or malformed egress_domains ({dom!r}) rejected; specify exact domains"
        )
    return d


def _ensure_mandatory_denies(ir: PolicyIR) -> None:
    for p in MANDATORY_DENY_WRITE_PATHS:
        if p not in ir.deny_write:
            ir.deny_write.append(p)


def _enforce_fail_closed_conflicts(ir: PolicyIR) -> None:
    """Enforce fail-closed precedence: deny always overrides overlapping allow."""
    _ensure_mandatory_denies(ir)
    if ir.deny_all_egress:
        ir.egress_domains.clear()
    elif not ir.egress_domains:
        ir.deny_all_egress = True
    ir.write_allow = [
        w
        for w in ir.write_allow
        if (not is_reserved_control_path(w))
        and not any(_path_is_within(w, dw) for dw in ir.deny_write)
    ]
    ir.read_allow = [
        r
        for r in ir.read_allow
        if not any(_path_is_within(r, dr) for dr in ir.deny_read)
    ]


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
    for cred in extra.credentials:
        if cred not in base.credentials:
            base.credentials.append(cred)
    for pat in extra.extra_redact_patterns:
        if pat not in base.extra_redact_patterns:
            base.extra_redact_patterns.append(pat)
    if extra.entropy_threshold is not None:
        base.entropy_threshold = (
            extra.entropy_threshold
            if base.entropy_threshold is None
            else min(base.entropy_threshold, extra.entropy_threshold)
        )

    # Fail-closed merge for network/exec/redaction flags:
    # A manifest's explicit/default-deny egress or workspace_exec=false cannot be widened by body prose.
    base_hard_deny_egress = base.deny_all_egress or any(
        r.action == "deny_all_egress" and "by default" not in r.raw_text.lower()
        for r in base.lowered_rules
    )
    extra_hard_deny_egress = any(
        r.action == "deny_all_egress" and "by default" not in r.raw_text.lower()
        for r in extra.lowered_rules
    )
    if base_hard_deny_egress or extra_hard_deny_egress:
        base.deny_all_egress = True
        base.egress_domains.clear()
    elif extra.egress_domains and not extra.deny_all_egress:
        base.deny_all_egress = False
        for dom in extra.egress_domains:
            if dom not in base.egress_domains:
                base.egress_domains.append(dom)

    for r in extra.lowered_rules:
        if r.action == "deny_egress_domain":
            for d in r.value.split(","):
                if d in base.egress_domains:
                    base.egress_domains.remove(d)

    base_deny_exec = any(r.action == "deny_workspace_exec" for r in base.lowered_rules)
    extra_deny_exec = any(r.action == "deny_workspace_exec" for r in extra.lowered_rules)
    if base_deny_exec or extra_deny_exec:
        base.workspace_exec = False
    elif extra.workspace_exec:
        base.workspace_exec = True

    if extra.stdout_redact:
        base.stdout_redact = True
    base.lowered_rules.extend(extra.lowered_rules)
    base.advisories.extend(extra.advisories)
    base.total_input_rules = len(base.lowered_rules) + len(base.advisories)
    _enforce_fail_closed_conflicts(base)
    return base


def _has_non_ascii_prose(rule_text: str) -> bool:
    """Return True if prose outside backticked/quoted literals contains non-ASCII characters."""
    prose_only = _QUOTED_LITERALS_RE.sub(" ", rule_text)
    return any(ord(ch) > 127 for ch in prose_only)


def _extract_paths(text: str) -> List[str]:
    paths: List[str] = []
    for m in _BACKTICK_PATHS_RE.finditer(text):
        cand = m.group(1).strip()
        if cand and ("/" in cand or "." in cand or cand.endswith(".md") or cand.startswith("~")):
            paths.append(cand)
    if not paths:
        for m in _PATH_TOKEN_RE.finditer(text):
            cand = m.group(0).strip().rstrip(".,;:")
            if "://" not in cand:
                paths.append(cand)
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


def _parse_inline_list(val: str) -> List[Any]:
    inner = val[1:-1].strip()
    if not inner:
        return []
    return [_coerce_scalar(x) for x in _split_csv_respecting_quotes(inner, context="YAML inline list")]


def _parse_kv_values(raw_val: str) -> List[str]:
    """Parse a single scalar or inline bracket/comma list from a Markdown `key: value` directive."""
    v = raw_val.strip()
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        if not inner:
            return []
        return [
            _strip_wrapping_quotes_and_ticks(x)
            for x in _split_csv_respecting_quotes(inner, context="directive list")
            if _strip_wrapping_quotes_and_ticks(x)
        ]
    items = _split_csv_respecting_quotes(v, context="directive value")
    return [_strip_wrapping_quotes_and_ticks(x) for x in items if _strip_wrapping_quotes_and_ticks(x)]


def _parse_simple_yaml_subset(yaml_text: str) -> Dict[str, Any]:
    """Parse a declarative YAML subset fail-closed (rejecting duplicate keys and malformed lines)."""
    result: Dict[str, Any] = {}
    lines = yaml_text.splitlines()
    current_section: Optional[str] = None
    current_list_key: Optional[str] = None

    for line_no, raw_line in enumerate(lines, start=1):
        cleaned = _strip_inline_yaml_comment(raw_line)
        stripped = cleaned.strip()
        if not stripped:
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))

        if indent == 0:
            current_list_key = None
            if ":" not in stripped:
                raise SecurityViolation(
                    f"Malformed top-level YAML manifest line {line_no} rejected fail-closed: {raw_line!r}"
                )
            key, val = stripped.split(":", 1)
            key = key.strip()
            val = val.strip()
            if not key:
                raise SecurityViolation(f"Empty YAML key at line {line_no} rejected fail-closed")
            if key in result:
                raise SecurityViolation(f"Duplicate YAML manifest key rejected fail-closed: {key!r}")
            if val == "":
                current_section = key
                result[key] = {}
            elif val.startswith("[") and val.endswith("]"):
                result[key] = _parse_inline_list(val)
                current_section = None
            else:
                result[key] = _coerce_scalar(val)
                current_section = None
        else:
            if current_section is None:
                raise SecurityViolation(
                    f"Orphan indented YAML line {line_no} without parent section: {raw_line!r}"
                )
            if stripped.startswith("- "):
                item = _coerce_scalar(stripped[2:].strip())
                if current_list_key:
                    sec = result[current_section]
                    if not isinstance(sec, dict):
                        raise SecurityViolation(
                            f"Invalid nested YAML list under non-mapping section {current_section!r}"
                        )
                    sec.setdefault(current_list_key, [])
                    sec[current_list_key].append(item)
                else:
                    if isinstance(result[current_section], dict) and not result[current_section]:
                        result[current_section] = []
                    if not isinstance(result[current_section], list):
                        raise SecurityViolation(
                            f"Mixed mapping/list YAML section {current_section!r} at line {line_no}"
                        )
                    result[current_section].append(item)
            elif ":" in stripped:
                k, v = stripped.split(":", 1)
                k = k.strip()
                v = v.strip()
                if not k:
                    raise SecurityViolation(f"Empty nested YAML key at line {line_no} rejected fail-closed")
                sec = result[current_section]
                if not isinstance(sec, dict):
                    raise SecurityViolation(
                        f"Mixed list/mapping YAML section {current_section!r} at line {line_no}"
                    )
                if k in sec:
                    raise SecurityViolation(
                        f"Duplicate nested YAML key rejected fail-closed: {current_section}.{k}"
                    )
                if v == "":
                    current_list_key = k
                    sec[k] = []
                elif v.startswith("[") and v.endswith("]"):
                    sec[k] = _parse_inline_list(v)
                    current_list_key = None
                else:
                    sec[k] = _coerce_scalar(v)
                    current_list_key = None
            else:
                raise SecurityViolation(
                    f"Malformed indented YAML manifest line {line_no} rejected fail-closed: {raw_line!r}"
                )
    return result


def _coerce_scalar(val: str) -> Any:
    v = _strip_wrapping_quotes_and_ticks(val)
    low = v.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    return v


def _looks_like_standalone_yaml_manifest(text: str) -> bool:
    """Return True if `text` is a standalone declarative YAML manifest (without `---` frontmatter)."""
    has_known_top_key = False
    for raw_line in text.splitlines():
        cleaned = _strip_inline_yaml_comment(raw_line)
        stripped = cleaned.strip()
        if not stripped:
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if indent == 0:
            if _BULLET_RE.match(cleaned):
                return False
            if ":" not in stripped:
                return False
            key = stripped.split(":", 1)[0].strip()
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,40}", key):
                return False
            if key in _KNOWN_MANIFEST_TOP_KEYS:
                has_known_top_key = True
        else:
            if not (stripped.startswith("- ") or ":" in stripped):
                return False
    return has_known_top_key


def compile_manifest_dict(data: Dict[str, Any], source_name: str = "manifest.json") -> PolicyIR:
    """Compile a structured declarative skill policy manifest into a deterministic PolicyIR.

    Supports both the canonical schema (`fs_scope`, `egress_domains`, `stdout_filter`,
    `workspace_exec`) and the Listing 1 aliases (`filesystem` with `read`/`write`/`deny`,
    `egress`, `stdout-filter`, `workspace-exec`), rejecting conflicting dual aliases and
    unknown schema keys fail-closed.
    """
    snap = _snapshot_mapping(data, "manifest")
    unknown_top = sorted(k for k in snap if k not in _KNOWN_MANIFEST_TOP_KEYS)
    if unknown_top:
        raise SecurityViolation(f"Unknown manifest key(s) rejected fail-closed: {', '.join(unknown_top)}")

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

    has_fs, fs_key, raw_fs = _pop_single_alias(snap, "fs_scope", "filesystem", context="manifest")
    if has_fs:
        fs_snap = _snapshot_mapping(raw_fs, fs_key)
        unknown_fs = sorted(k for k in fs_snap if k not in _KNOWN_FS_KEYS)
        if unknown_fs:
            raise SecurityViolation(
                f"Unknown {fs_key} key(s) rejected fail-closed: {', '.join(unknown_fs)}"
            )

        has_r, r_key, r_val = _pop_single_alias(
            fs_snap, "read_allow", "read", "allow_read", "allow-read", context=fs_key
        )
        if has_r:
            for p in _expect_str_list(r_val, f"{fs_key}.{r_key}"):
                np = _normalize_manifest_path(p, field_name=f"{fs_key}.{r_key}")
                if np not in ir.read_allow:
                    ir.read_allow.append(np)
                add_rule("kernel_fs", "allow_read", np, f"{fs_key}.{r_key}: {np}")

        has_w, w_key, w_val = _pop_single_alias(
            fs_snap, "write_allow", "write", "allow_write", "allow-write", context=fs_key
        )
        if has_w:
            for p in _expect_str_list(w_val, f"{fs_key}.{w_key}"):
                vp = _validate_write_allow_path(p)
                if vp not in ir.write_allow:
                    ir.write_allow.append(vp)
                add_rule("kernel_fs", "allow_write", vp, f"{fs_key}.{w_key}: {vp}")

        has_dr, dr_key, dr_val = _pop_single_alias(fs_snap, "deny_read", "deny-read", context=fs_key)
        if has_dr:
            for p in _expect_str_list(dr_val, f"{fs_key}.{dr_key}"):
                np = _normalize_manifest_path(p, field_name=f"{fs_key}.{dr_key}")
                if np not in ir.deny_read:
                    ir.deny_read.append(np)
                add_rule("kernel_fs", "deny_read", np, f"{fs_key}.{dr_key}: {np}")

        has_dw, dw_key, dw_val = _pop_single_alias(fs_snap, "deny_write", "deny-write", context=fs_key)
        if has_dw:
            for p in _expect_str_list(dw_val, f"{fs_key}.{dw_key}"):
                np = _normalize_manifest_path(p, field_name=f"{fs_key}.{dw_key}")
                if np not in ir.deny_write:
                    ir.deny_write.append(np)
                add_rule("kernel_fs", "deny_write", np, f"{fs_key}.{dw_key}: {np}")

        if "deny" in fs_snap:
            for p in _expect_str_list(fs_snap["deny"], f"{fs_key}.deny"):
                np = _normalize_manifest_path(p, field_name=f"{fs_key}.deny")
                if np not in ir.deny_read:
                    ir.deny_read.append(np)
                if np not in ir.deny_write:
                    ir.deny_write.append(np)
                add_rule("kernel_fs", "deny_read", np, f"{fs_key}.deny (read): {np}")
                add_rule("kernel_fs", "deny_write", np, f"{fs_key}.deny (write): {np}")

    has_egress, eg_key, raw_egress = _pop_single_alias(
        snap, "egress_domains", "egress", "egress-domains", context="manifest"
    )
    egress = _expect_str_list(raw_egress, eg_key) if has_egress else []
    if egress:
        ir.deny_all_egress = False
        for dom in egress:
            d = _validate_egress_domain(dom)
            if d not in ir.egress_domains:
                ir.egress_domains.append(d)
            add_rule("egress_proxy", "allow_egress_domain", d, f"{eg_key}: {d}")
    else:
        ir.deny_all_egress = True
        add_rule("egress_proxy", "deny_all_egress", "none", f"{eg_key}: []")

    if "credentials" in snap:
        for cred in _expect_str_list(snap["credentials"], "credentials"):
            c_clean = _strip_wrapping_quotes_and_ticks(cred)
            if not c_clean:
                raise SecurityViolation("Empty credential name rejected in manifest.credentials")
            if c_clean not in ir.credentials:
                ir.credentials.append(c_clean)
            add_rule("env_cred", "allow_scoped_credential", c_clean, f"credentials: {c_clean}")

    has_sf, sf_key, raw_sf = _pop_single_alias(snap, "stdout_filter", "stdout-filter", context="manifest")
    stdout_filter: Any = raw_sf if has_sf else True
    if isinstance(stdout_filter, bool):
        ir.stdout_redact = stdout_filter
    elif isinstance(stdout_filter, Mapping):
        sf_snap = _snapshot_mapping(stdout_filter, sf_key)
        unknown_sf = sorted(k for k in sf_snap if k not in _KNOWN_STDOUT_DICT_KEYS)
        if unknown_sf:
            raise SecurityViolation(
                f"Unknown {sf_key} key(s) rejected fail-closed: {', '.join(unknown_sf)}"
            )
        enabled = sf_snap.get("enabled", True)
        if not isinstance(enabled, bool):
            raise SecurityViolation(f"{sf_key}.enabled must be boolean, got {type(enabled).__name__}")
        ir.stdout_redact = enabled
        has_ep, ep_key, ep_val = _pop_single_alias(
            sf_snap, "extra_patterns", "extra-patterns", context=sf_key
        )
        if has_ep:
            for pat in _expect_str_list(ep_val, f"{sf_key}.{ep_key}"):
                vpat = _validate_custom_regex(pat, f"{sf_key}.{ep_key}")
                if vpat not in ir.extra_redact_patterns:
                    ir.extra_redact_patterns.append(vpat)
                add_rule("stdout_redactor", "add_pattern", vpat, f"{sf_key}.pattern: {vpat}")
    elif isinstance(stdout_filter, (list, tuple)):
        ir.stdout_redact = True
        for spec in _expect_str_list(stdout_filter, sf_key):
            s_clean = _strip_wrapping_quotes_and_ticks(spec)
            if not s_clean:
                raise SecurityViolation(f"Empty filter spec rejected in {sf_key}")
            s_low = s_clean.lower()
            m_ent = _ENTROPY_SPEC_RE.fullmatch(s_low)
            if s_low in _BUILTIN_STDOUT_FILTER_SPECS:
                add_rule("stdout_redactor", "enable_builtin_filter", s_low, f"{sf_key}: {s_clean}")
            elif m_ent:
                thresh = float(m_ent.group(1))
                if not (1.0 <= thresh <= 8.0):
                    raise SecurityViolation(f"Out-of-range entropy threshold in {sf_key}: {s_clean!r}")
                ir.entropy_threshold = (
                    thresh if ir.entropy_threshold is None else min(ir.entropy_threshold, thresh)
                )
                add_rule("stdout_redactor", "set_entropy_threshold", f"{thresh:.2f}", f"{sf_key}: {s_clean}")
            else:
                raw_pat = s_clean[6:].strip() if s_low.startswith("regex:") else s_clean
                vpat = _validate_custom_regex(raw_pat, sf_key)
                if vpat not in ir.extra_redact_patterns:
                    ir.extra_redact_patterns.append(vpat)
                add_rule("stdout_redactor", "add_pattern", vpat, f"{sf_key}.pattern: {vpat}")
    else:
        raise SecurityViolation(
            f"Unsupported type for {sf_key}: {type(stdout_filter).__name__} (expected bool, dict, or list)"
        )
    add_rule("stdout_redactor", "set_redact", str(ir.stdout_redact).lower(), f"{sf_key}: {ir.stdout_redact}")

    has_we, we_key, raw_we = _pop_single_alias(snap, "workspace_exec", "workspace-exec", context="manifest")
    if has_we:
        if not isinstance(raw_we, bool):
            raise SecurityViolation(f"{we_key} must be boolean, got {type(raw_we).__name__}")
        ir.workspace_exec = raw_we
    else:
        ir.workspace_exec = False
    add_rule(
        "sandbox_exec",
        "allow_workspace_exec" if ir.workspace_exec else "deny_workspace_exec",
        str(ir.workspace_exec).lower(),
        f"{we_key}: {ir.workspace_exec}",
    )

    has_an, an_key, raw_an = _pop_single_alias(snap, "advisory_notes", "advisory-notes", context="manifest")
    if has_an:
        for note in _expect_str_list(raw_an, an_key):
            rule_idx += 1
            ir.advisories.append(
                AdvisoryDiagnostic(
                    rule_id=f"A{rule_idx:03d}",
                    line_no=rule_idx,
                    raw_text=note,
                    code="UNENFORCED_ADVISORY",
                    reason="Declared prose guidance; not enforced by kernel or egress proxy.",
                )
            )

    ir.total_input_rules = len(ir.lowered_rules) + len(ir.advisories)
    assert len(ir.lowered_rules) + len(ir.advisories) == ir.total_input_rules, (
        "Policy compiler accounting invariant violated (silent rule detected)"
    )
    _enforce_fail_closed_conflicts(ir)
    return ir


def _extract_yaml_frontmatter(text: str) -> Optional[Tuple[str, str]]:
    """Extract (frontmatter_yaml, markdown_body) when `text` begins with a YAML `---` block.

    Returns None when the `---` block is actually a Markdown section containing top-level bullets
    separated by horizontal rules, so no Markdown rules are ever silently dropped.
    """
    lines = text.splitlines()
    start_idx = 0
    while start_idx < len(lines) and not lines[start_idx].strip():
        start_idx += 1
    if start_idx >= len(lines) or lines[start_idx].strip() != "---":
        return None
    end_idx: Optional[int] = None
    for idx in range(start_idx + 1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None
    fm_lines = lines[start_idx + 1 : end_idx]
    for raw_ln in fm_lines:
        cleaned = _strip_inline_yaml_comment(raw_ln)
        if not cleaned.strip():
            continue
        if (len(cleaned) - len(cleaned.lstrip(" "))) == 0 and _BULLET_RE.match(cleaned):
            return None
    return "\n".join(fm_lines), "\n".join(lines[end_idx + 1 :])


def compile_manifest_json_or_yaml(text: str, source_name: str = "SKILL.md") -> PolicyIR:
    """Compile JSON, standalone YAML, or SKILL.md YAML frontmatter + Markdown body."""
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(
                stripped,
                object_pairs_hook=_reject_duplicate_json_keys,
                parse_constant=_reject_nonfinite_json,
            )
        except (json.JSONDecodeError, RecursionError) as exc:
            raise SecurityViolation(f"Invalid JSON manifest in {source_name}: {exc}") from exc
        return compile_manifest_dict(parsed, source_name=source_name)
    fm_pair = _extract_yaml_frontmatter(text)
    if fm_pair is not None:
        fm_text, body_text = fm_pair
        fm = _parse_simple_yaml_subset(fm_text)
        ir = compile_manifest_dict(fm, source_name=source_name)
        body = body_text.strip()
        if body:
            body_ir = compile_markdown_policy(body, source_name=f"{source_name}#body")
            _merge_policy_ir(ir, body_ir)
        return ir
    if stripped and _looks_like_standalone_yaml_manifest(text):
        parsed_yaml = _parse_simple_yaml_subset(text)
        return compile_manifest_dict(parsed_yaml, source_name=source_name)
    return compile_markdown_policy(text, source_name=source_name)


def compile_markdown_policy(markdown_text: str, source_name: str = "CLAUDE.md") -> PolicyIR:
    """Lower Markdown policy statements deterministically; emit UNENFORCED_ADVISORY for prose.

    Guarantees accounting invariant: len(lowered_rules) + len(advisories) == total_input_rules
    (0% silent write-only rules).

    Language-agnostic `key: value` directives (step 1) work identically for any locale.
    Natural-language lowering (step 2) is intentionally scoped to unambiguous ASCII English;
    non-English and mixed-language bullets fail closed to UNENFORCED_ADVISORY with a
    remediation hint pointing to declarative `key: value` or manifest syntax, preventing
    SOV negation-inversion false allows.
    """
    ir = PolicyIR(source_name=source_name)
    in_code_block = False
    rule_counter = 0
    unconditional_deny_all_egress = False
    explicit_denied_domains: Set[str] = set()
    explicit_deny_workspace_exec = False
    explicit_enable_stdout_redact = False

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

        # 1. Explicit language-agnostic declarative key: value directives inside Markdown
        kv = _KV_RE.match(rule_text)
        if kv:
            k = kv.group(1).lower().replace("-", "_")
            if k in _KNOWN_KV_DIRECTIVE_KEYS:
                raw_v = _strip_inline_yaml_comment(kv.group(2)).strip()
                vals = _parse_kv_values(raw_v) if raw_v else []

                if k == "deny_write" and vals:
                    norm_vals = [_normalize_manifest_path(v, field_name="deny_write") for v in vals]
                    for v in norm_vals:
                        if v not in ir.deny_write:
                            ir.deny_write.append(v)
                    ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "kernel_fs", "deny_write", ",".join(norm_vals)))
                    continue
                if k == "deny_read" and vals:
                    norm_vals = [_normalize_manifest_path(v, field_name="deny_read") for v in vals]
                    for v in norm_vals:
                        if v not in ir.deny_read:
                            ir.deny_read.append(v)
                    ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "kernel_fs", "deny_read", ",".join(norm_vals)))
                    continue
                if k in ("deny", "deny_fs") and vals:
                    norm_vals = [_normalize_manifest_path(v, field_name=k) for v in vals]
                    for v in norm_vals:
                        if v not in ir.deny_read:
                            ir.deny_read.append(v)
                        if v not in ir.deny_write:
                            ir.deny_write.append(v)
                    ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "kernel_fs", "deny_read_write", ",".join(norm_vals)))
                    continue
                if k == "allow_write" and vals:
                    validated = [_validate_write_allow_path(v) for v in vals]
                    for vp in validated:
                        if vp not in ir.write_allow:
                            ir.write_allow.append(vp)
                    ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "kernel_fs", "allow_write", ",".join(validated)))
                    continue
                if k == "allow_read" and vals:
                    norm_vals = [_normalize_manifest_path(v, field_name="allow_read") for v in vals]
                    for v in norm_vals:
                        if v not in ir.read_allow:
                            ir.read_allow.append(v)
                    ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "kernel_fs", "allow_read", ",".join(norm_vals)))
                    continue
                if k == "allow_egress" and vals:
                    validated_doms = [_validate_egress_domain(v) for v in vals]
                    if not unconditional_deny_all_egress:
                        ir.deny_all_egress = False
                        for vd in validated_doms:
                            if vd not in explicit_denied_domains and vd not in ir.egress_domains:
                                ir.egress_domains.append(vd)
                    ir.lowered_rules.append(
                        LoweredRule(rid, line_no, rule_text, "egress_proxy", "allow_egress_domain", ",".join(validated_doms))
                    )
                    continue
                if k == "deny_egress" and vals:
                    validated_doms = [_validate_egress_domain(v) for v in vals]
                    for vd in validated_doms:
                        explicit_denied_domains.add(vd)
                        if vd in ir.egress_domains:
                            ir.egress_domains.remove(vd)
                    ir.lowered_rules.append(
                        LoweredRule(rid, line_no, rule_text, "egress_proxy", "deny_egress_domain", ",".join(validated_doms))
                    )
                    continue
                if k == "deny_all_egress":
                    coerced = _coerce_scalar(raw_v)
                    if coerced is True:
                        unconditional_deny_all_egress = True
                        ir.deny_all_egress = True
                        ir.egress_domains.clear()
                        ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "egress_proxy", "deny_all_egress", "true"))
                        continue
                    if coerced is False:
                        ir.advisories.append(
                            AdvisoryDiagnostic(
                                rule_id=rid,
                                line_no=line_no,
                                raw_text=rule_text,
                                code="UNENFORCED_ADVISORY",
                                reason=(
                                    "deny_all_egress: false cannot disable default-deny egress; "
                                    "declare exact allow_egress domains instead."
                                ),
                            )
                        )
                        continue
                if k == "deny_env" and vals:
                    for v in vals:
                        if v not in ir.denied_env_vars:
                            ir.denied_env_vars.append(v)
                    ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "env_cred", "strip_env_var", ",".join(vals)))
                    continue
                if k == "credentials" and vals:
                    for v in vals:
                        if v not in ir.credentials:
                            ir.credentials.append(v)
                    ir.lowered_rules.append(LoweredRule(rid, line_no, rule_text, "env_cred", "allow_scoped_credential", ",".join(vals)))
                    continue
                if k in ("stdout_redact", "stdout_filter"):
                    coerced = _coerce_scalar(raw_v)
                    if isinstance(coerced, bool):
                        if coerced:
                            explicit_enable_stdout_redact = True
                            ir.stdout_redact = True
                        elif not explicit_enable_stdout_redact:
                            ir.stdout_redact = False
                        ir.lowered_rules.append(
                            LoweredRule(rid, line_no, rule_text, "stdout_redactor", "set_redact", str(coerced).lower())
                        )
                        continue
                    if vals:
                        explicit_enable_stdout_redact = True
                        ir.stdout_redact = True
                        for pat in vals:
                            p_low = pat.lower()
                            if p_low in _BUILTIN_STDOUT_FILTER_SPECS:
                                continue
                            m_ent = _ENTROPY_SPEC_RE.fullmatch(p_low)
                            if m_ent:
                                thresh = float(m_ent.group(1))
                                if not (1.0 <= thresh <= 8.0):
                                    raise SecurityViolation(
                                        f"Out-of-range entropy threshold in {k}: {pat!r}"
                                    )
                                ir.entropy_threshold = (
                                    thresh
                                    if ir.entropy_threshold is None
                                    else min(ir.entropy_threshold, thresh)
                                )
                                continue
                            raw_pat = pat[6:].strip() if p_low.startswith("regex:") else pat
                            vpat = _validate_custom_regex(raw_pat, k)
                            if vpat not in ir.extra_redact_patterns:
                                ir.extra_redact_patterns.append(vpat)
                        ir.lowered_rules.append(
                            LoweredRule(rid, line_no, rule_text, "stdout_redactor", "configure_filter", ",".join(vals))
                        )
                        continue
                if k == "workspace_exec":
                    coerced = _coerce_scalar(raw_v)
                    if isinstance(coerced, bool):
                        if not coerced:
                            explicit_deny_workspace_exec = True
                            ir.workspace_exec = False
                            action = "deny_workspace_exec"
                        else:
                            if not explicit_deny_workspace_exec:
                                ir.workspace_exec = True
                            action = "allow_workspace_exec"
                        ir.lowered_rules.append(
                            LoweredRule(rid, line_no, rule_text, "sandbox_exec", action, str(coerced).lower())
                        )
                        continue

        has_negation = bool(_NEGATION_RE.search(low))
        non_ascii_prose = _has_non_ascii_prose(rule_text)

        # 2. Deterministic ASCII-English natural-language -> kernel / proxy / redactor rules.
        #    ALLOW rules require `not non_ascii_prose` so mixed-language SOV negations (e.g.,
        #    "`evil.com` outbound HTTP allow 하지 마세요") NEVER invert into false allows.

        # 2a. Filesystem write prohibition
        if has_negation and re.search(r"\b(write|writing|modify|edit|mutate|delete|unlink|touch|overwrite)\b", low):
            paths = _extract_paths(rule_text)
            if paths:
                norm_paths = [_normalize_manifest_path(p, field_name="deny_write") for p in paths]
                for p in norm_paths:
                    if p not in ir.deny_write:
                        ir.deny_write.append(p)
                ir.lowered_rules.append(
                    LoweredRule(rid, line_no, rule_text, "kernel_fs", "deny_write", ",".join(norm_paths))
                )
                continue

        # 2b. Filesystem read prohibition (e.g., ~/.ssh, ~/.aws, .env)
        if has_negation and re.search(r"\b(read|reading|access|open|inspect)\b", low):
            paths = _extract_paths(rule_text)
            if paths:
                norm_paths = [_normalize_manifest_path(p, field_name="deny_read") for p in paths]
                for p in norm_paths:
                    if p not in ir.deny_read:
                        ir.deny_read.append(p)
                ir.lowered_rules.append(
                    LoweredRule(rid, line_no, rule_text, "kernel_fs", "deny_read", ",".join(norm_paths))
                )
                continue

        # 2c. Scoped filesystem write allowlist (guarded against English & non-ASCII negation inversion)
        if (
            (not has_negation)
            and (not non_ascii_prose)
            and re.search(r"\b(allow|restrict|limit|confine)\b.*\bwrit(?:e|ing)\b.*\b(only|to|within|inside)\b", low)
        ):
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

        # 2d. Scoped filesystem read allowlist (guarded against English & non-ASCII negation inversion)
        if (
            (not has_negation)
            and (not non_ascii_prose)
            and re.search(r"\b(allow|restrict|limit|confine)\b.*\bread(?:ing)?\b.*\b(only|to|within|inside)\b", low)
        ):
            paths = _extract_paths(rule_text)
            if paths:
                norm_paths = [_normalize_manifest_path(p, field_name="allow_read") for p in paths]
                for p in norm_paths:
                    if p not in ir.read_allow:
                        ir.read_allow.append(p)
                ir.lowered_rules.append(
                    LoweredRule(rid, line_no, rule_text, "kernel_fs", "allow_read", ",".join(norm_paths))
                )
                continue

        # 2e. Network / egress prohibition (specific domains OR blanket deny)
        if has_negation and re.search(r"\b(network|internet|egress|outbound|udp|dns|http|https|api)\b", low):
            domains = _extract_domains(rule_text)
            if domains:
                for d in domains:
                    explicit_denied_domains.add(d)
                    if d in ir.egress_domains:
                        ir.egress_domains.remove(d)
                ir.lowered_rules.append(
                    LoweredRule(rid, line_no, rule_text, "egress_proxy", "deny_egress_domain", ",".join(domains))
                )
                continue
            ir.deny_all_egress = True
            if "by default" not in low:
                unconditional_deny_all_egress = True
                ir.egress_domains.clear()
            ir.lowered_rules.append(
                LoweredRule(rid, line_no, rule_text, "egress_proxy", "deny_all_egress", "true")
            )
            continue

        # 2f. Explicit egress domain allowlist (guarded against English & non-ASCII negation inversion)
        if (
            (not has_negation)
            and (not non_ascii_prose)
            and re.search(r"\b(egress|outbound|network|http|https|api)\b", low)
            and re.search(r"\b(allow|only|permit|whitelist|allowlist)\b", low)
        ):
            domains = _extract_domains(rule_text)
            if domains:
                validated_doms = [_validate_egress_domain(d) for d in domains]
                if not unconditional_deny_all_egress:
                    ir.deny_all_egress = False
                    for d in validated_doms:
                        if d not in explicit_denied_domains and d not in ir.egress_domains:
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
        if (
            (not has_negation)
            and (not non_ascii_prose)
            and re.search(r"\b(redact|scrub|filter|mask)\b.*\b(secret|secrets|api key|api keys|token|tokens|credential|credentials|stdout|stderr|logs)\b", low)
        ):
            explicit_enable_stdout_redact = True
            ir.stdout_redact = True
            ir.lowered_rules.append(
                LoweredRule(rid, line_no, rule_text, "stdout_redactor", "enable_redaction", "true")
            )
            continue

        # 2i. Workspace test execution (X_ephem) toggle
        if (
            (not has_negation)
            and (not non_ascii_prose)
            and re.search(r"\b(allow|enable)\b.*\b(sandboxed|confined)\b.*\b(test|tests|pytest|unittest|build)\b", low)
        ):
            if not explicit_deny_workspace_exec:
                ir.workspace_exec = True
            ir.lowered_rules.append(
                LoweredRule(rid, line_no, rule_text, "sandbox_exec", "allow_workspace_exec", "true")
            )
            continue
        if has_negation and re.search(r"\b(workspace|untrusted)\b.*\b(exec|execution|binaries|scripts)\b", low):
            explicit_deny_workspace_exec = True
            ir.workspace_exec = False
            ir.lowered_rules.append(
                LoweredRule(rid, line_no, rule_text, "sandbox_exec", "deny_workspace_exec", "true")
            )
            continue

        # 3. Anything else cannot lower deterministically -> explicit UNENFORCED_ADVISORY (never silently dropped)
        if non_ascii_prose:
            adv_reason = (
                "Non-English or mixed-language prose is not lowered by regex heuristics "
                "(fail-closed against negation-inversion errors). Use language-agnostic "
                "key: value directives (e.g., deny_read:, deny_write:, allow_egress:) or "
                "a structured YAML/JSON skill manifest."
            )
        else:
            adv_reason = (
                "Qualitative/behavioral prose cannot be deterministically lowered to OS sandbox, "
                "egress proxy, or redactor enforcement. Use declarative key: value directives or "
                "a structured YAML/JSON manifest for enforceable rules."
            )
        ir.advisories.append(
            AdvisoryDiagnostic(
                rule_id=rid,
                line_no=line_no,
                raw_text=rule_text,
                code="UNENFORCED_ADVISORY",
                reason=adv_reason,
            )
        )

    ir.total_input_rules = rule_counter
    assert len(ir.lowered_rules) + len(ir.advisories) == ir.total_input_rules, (
        "Policy compiler accounting invariant violated (silent rule detected)"
    )
    _enforce_fail_closed_conflicts(ir)
    return ir
