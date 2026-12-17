"""密钥扫描、变量命名与脱敏。

导出时所有命中值都会被替换为 `{{ENV_VAR_NAME}}` 占位符：
  * redact 模式：明文直接丢弃，bundle 可安全入库；
  * vault 模式：明文写入加密保险箱，导入时凭口令回填。
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Iterator

from ai_porter.core.jsonpath import select
from ai_porter.core.models import SecretRef, SecretRule

# (名称, 正则, 置信度)
BUILTIN_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("sk- 密钥", re.compile(r"\bsk-(?:ant-|proj-|live-)?[A-Za-z0-9_\-]{20,}"), "high"),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}"), "high"),
    ("AWS AccessKey", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"), "high"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "high"),
    ("Groq key", re.compile(r"\bgsk_[A-Za-z0-9]{20,}"), "high"),
    ("HuggingFace token", re.compile(r"\bhf_[A-Za-z0-9]{25,}"), "high"),
    ("GitLab PAT", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}"), "high"),
    ("Stripe key", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"), "high"),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "high"),
    ("Bearer token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*"), "high"),
    ("私钥块", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), "high"),
    ("URL 内嵌口令", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s/:@]+:[^\s/@]{3,}@"), "high"),
    ("key=value 密钥", re.compile(
        r"(?i)\b([A-Za-z0-9_\-.]*(?:api[_\-]?key|apikey|secret[_\-]?key|client[_\-]?secret|"
        r"access[_\-]?key|private[_\-]?key|auth[_\-]?token|access[_\-]?token|refresh[_\-]?token|"
        r"id[_\-]?token|bearer[_\-]?token|token|password|passwd|passphrase|credential|credentials|secret)"
        r"[A-Za-z0-9_\-.]*)\s*[:=]\s*[\"']?([^\s\"',;]{8,})"), "medium"),
]

_SECRET_NOUNS = (
    r"api[_\-]?key|apikey|secret[_\-]?key|client[_\-]?secret|access[_\-]?key|private[_\-]?key|"
    r"auth[_\-]?token|access[_\-]?token|refresh[_\-]?token|id[_\-]?token|bearer[_\-]?token|"
    r"token|password|passwd|passphrase|credential|credentials|secret"
)
SECRET_KEY_RE = re.compile(
    rf"(?i)(?:^|[_\-.])(?:{_SECRET_NOUNS})(?:$|[_\-.])|(?:^|[_\-.])(?:authorization)(?:$)")
NON_SECRET_KEY_RE = re.compile(
    r"(?i)(?:^|[_\-.])(?:max|min|num|total|context|input|output|completion|prompt|remaining|used|"
    r"requested|limit|budget|trigger|keyword|search|stop|special|reserved|pad|mask|vocab|sequence|"
    r"chunk|batch)[_\-]?(?:tokens?|secrets?|keys?)(?:$|[_\-.])|"
    r"(?:^|[_\-.])(?:token_count|token_limit|token_budget|token_type|token_url|token_name|secret_name|"
    r"key_name|key_type|key_id|author|authors|auth_method|auth_type|auth_mode|auth_scheme|auth_flow|"
    r"auth_provider|auth_strategy|authorization_context|authorization_mode)(?:$|[_\-.])")
_PLACEHOLDER_RE = re.compile(r"^(\$\{.*\}|\{\{.*\}\}|<.*>|%.*%|\$[A-Za-z_][A-Za-z0-9_]*)$")
_TRIVIAL = {"null", "none", "true", "false", "undefined", "changeme", "xxx", "xxxx", "todo", "n/a"}
_ASSIGN_HINT_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_\-]*)\s*[\"']?\s*[:=]\s*[\"']?\s*$")


def is_placeholder(value: str) -> bool:
    v = value.strip().strip("\"'")
    if not v or _PLACEHOLDER_RE.match(v):
        return True
    low = v.lower()
    if low in _TRIVIAL:
        return True
    return bool(re.search(r"(your|example|dummy|placeholder|redacted|\.\.\.|xxxx)", low))


def mask(value: str) -> str:
    s = value.strip().strip("\"'")
    m = re.match(r"^[A-Za-z0-9]{2,12}[-_]", s)
    prefix = m.group(0) if m else s[:3]
    return f"{prefix}***(len={len(s)})"


def is_secret_key(name: str) -> bool:
    """键名像密钥字段，且不是 max_tokens / author 这类常见误报。"""
    return bool(SECRET_KEY_RE.search(name)) and not NON_SECRET_KEY_RE.match(name)


def looks_secret(value: str) -> bool:
    """启发式值的可信度判断：太短、纯标识符、纯数字的一律放过，宁可漏报也不破坏内容。"""
    s = value.strip().strip("\"'")
    if len(s) < 8 or is_placeholder(s):
        return False
    classes = sum(bool(re.search(p, s)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    return classes >= 3 or len(s) >= 16


def suggest_env(hint: str | None, value: str, prefix: str = "AIPORTER_SECRET") -> str:
    if hint:
        name = re.sub(r"[^A-Za-z0-9_]", "_", hint).strip("_").upper()
        name = re.sub(r"_+", "_", name)
        if name and not name[0].isdigit():
            return name
    return f"{prefix}_{hashlib.sha256(value.encode()).hexdigest()[:8].upper()}"


class NameRegistry:
    """同一明文复用同一变量名；不同明文撞名时自动加后缀。"""

    def __init__(self, prefix: str = "AIPORTER_SECRET") -> None:
        self.prefix = prefix
        self._by_value: dict[str, str] = {}
        self._by_name: dict[str, str] = {}

    def name_for(self, value: str, hint: str | None = None) -> str:
        if value in self._by_value:
            return self._by_value[value]
        base = suggest_env(hint, value, self.prefix)
        name, i = base, 2
        while name in self._by_name and self._by_name[name] != value:
            name = f"{base}_{i}"
            i += 1
        self._by_value[value] = name
        self._by_name[name] = value
        return name


@dataclass
class Finding:
    pointer: str
    kind: str
    value: str
    hint: str | None
    conf: str
    parent: Any = None   # 结构化扫描时记录容器，便于原地替换
    key: Any = None


def _walk(value: Any, parent: Any, key: Any, pointer: str) -> Iterator[tuple[Any, Any, Any, str]]:
    yield parent, key, value, pointer
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _walk(v, value, k, f"{pointer}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _walk(v, value, i, f"{pointer}[{i}]")


def _line_hint(line: str, pos: int) -> str | None:
    m = _ASSIGN_HINT_RE.search(line[:pos])
    return m.group(1) if m else None


def has_strong_pattern(value: str) -> bool:
    return any(pat.search(value) for kind, pat, conf in BUILTIN_PATTERNS if conf == "high")


class SecretScanner:
    def __init__(self, rules: list[SecretRule] | None = None) -> None:
        self.rules = rules or []

    # -- 结构化文档（JSON/JSONC） ---------------------------------------- #
    def scan_structured(self, doc: Any) -> list[Finding]:
        found: dict[tuple[str, str], Finding] = {}
        for rule in self.rules:
            for node in select(doc, rule.path):
                val = node.value
                if not isinstance(val, str) or is_placeholder(val):
                    continue
                key = node.key if isinstance(node.key, str) else None
                if rule.kind == "regex" and not re.search(rule.pattern or "", val):
                    continue
                if rule.kind == "env_value" and not (key and is_secret_key(key)) \
                        and not has_strong_pattern(val):
                    continue   # 声明为环境变量值，但既不像密钥字段也没命中强特征 → 保留（如 BASE_URL、MODEL）
                hint = key
                if rule.name:
                    names = select(doc, rule.name)
                    if names and isinstance(names[0].value, str):
                        hint = names[0].value
                found[(node.pointer, val)] = Finding(node.pointer, f"rule:{rule.kind}", val, hint, "high",
                                                     node.parent, node.key)

        for parent, key, val, pointer in _walk(doc, None, None, "$"):
            if not isinstance(val, str) or is_placeholder(val):
                continue
            if isinstance(key, str) and is_secret_key(key) and looks_secret(val):
                found.setdefault((pointer, val),
                                 Finding(pointer, "key=value 密钥", val, key, "medium", parent, key))
            for kind, pat, conf in BUILTIN_PATTERNS:
                if kind == "key=value 密钥":
                    continue
                m = pat.search(val)
                if m and not is_placeholder(m.group(0)):
                    found.setdefault((pointer, m.group(0)),
                                     Finding(pointer, kind, m.group(0),
                                             key if isinstance(key, str) else None, conf, parent, key))
        return list(found.values())

    # -- 文本（TOML/YAML/rc/纯文本） -------------------------------------- #
    def scan_text(self, text: str, allow_heuristic: bool = True) -> list[Finding]:
        """allow_heuristic=False 时只保留强特征匹配，用于文档类文件，避免误伤示例文本。"""
        found: dict[tuple[str, str], Finding] = {}
        for lineno, line in enumerate(text.splitlines(), 1):
            pointer = f"line:{lineno}"
            for kind, pat, conf in BUILTIN_PATTERNS:
                if kind == "key=value 密钥" and not allow_heuristic:
                    continue
                for m in pat.finditer(line):
                    if kind == "key=value 密钥":
                        name, val = m.group(1), m.group(2)
                        if not is_secret_key(name) or not looks_secret(val):
                            continue
                        found.setdefault((pointer, val), Finding(pointer, kind, val, name, conf))
                    else:
                        val = m.group(0)
                        if is_placeholder(val):
                            continue
                        found.setdefault((pointer, val),
                                         Finding(pointer, kind, val, _line_hint(line, m.start()), conf))
        for rule in self.rules:
            if rule.kind != "regex" or rule.path != "$" or not rule.pattern:
                continue
            for m in re.finditer(rule.pattern, text, re.M):
                val = m.group(0)
                if is_placeholder(val):
                    continue
                lineno = text.count("\n", 0, m.start()) + 1
                found.setdefault((f"line:{lineno}", val),
                                 Finding(f"line:{lineno}", "rule:regex", val, None, "high"))
        return list(found.values())


def _ref(f: Finding, name: str, vault: dict[str, str] | None) -> SecretRef:
    if vault is not None:
        vault[f"{{{{{name}}}}}"] = f.value
    return SecretRef(
        pointer=f.pointer,
        env_var=name,
        placeholder=f"{{{{{name}}}}}",
        value_sha256_prefix=hashlib.sha256(f.value.encode()).hexdigest()[:6],
        vault_ref=f"vault/secrets.enc#{{{{{name}}}}}" if vault is not None else None,
    )


def apply_structured(doc: Any, findings: list[Finding], registry: NameRegistry,
                     vault: dict[str, str] | None) -> list[SecretRef]:
    """原地把命中值替换为占位符，返回 manifest 用的 SecretRef 列表。"""
    refs: list[SecretRef] = []
    for f in findings:
        name = registry.name_for(f.value, f.hint)
        placeholder = f"{{{{{name}}}}}"
        if f.parent is not None:
            try:
                current = f.parent[f.key]
            except (KeyError, IndexError, TypeError):
                current = None
            if isinstance(current, str) and f.value in current:
                f.parent[f.key] = current.replace(f.value, placeholder)
        else:
            for node in select(doc, f.pointer):
                if isinstance(node.value, str) and f.value in node.value:
                    node.parent[node.key] = node.value.replace(f.value, placeholder)
        refs.append(_ref(f, name, vault))
    return refs


def apply_text(text: str, findings: list[Finding], registry: NameRegistry,
               vault: dict[str, str] | None) -> tuple[str, list[SecretRef]]:
    refs: list[SecretRef] = []
    out = text
    for f in sorted(findings, key=lambda x: -len(x.value)):   # 长值优先，避免被短值切碎
        name = registry.name_for(f.value, f.hint)
        out = out.replace(f.value, f"{{{{{name}}}}}")
        refs.append(_ref(f, name, vault))
    return out, refs
