#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ai-porter Phase 0 探针：只读扫描本机 AI 工作环境资产。

保证：
  * 只读：不创建 / 不修改 / 不删除任何文件
  * 不联网：只读本地文件 + 只读子命令（brew list、npm ls -g、--list-extensions ...）
  * 不泄露：命中的密钥只显示前缀与长度，绝不打印明文

用法：
  python3 probe_scan.py                    # 终端报告
  python3 probe_scan.py --json out.json    # 同时导出结构化结果
  python3 probe_scan.py --no-runtime       # 跳过包管理器 / 扩展清单（更快）
  python3 probe_scan.py --project ~/code   # 额外扫描项目级规则文件（可重复）
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

HOME = Path.home()
APP_SUPPORT = HOME / "Library" / "Application Support"

# --------------------------------------------------------------------------- #
# 基础工具
# --------------------------------------------------------------------------- #


def expand(p: str) -> Path:
    return Path(os.path.expanduser(p))


def short(p: Path) -> str:
    s = str(p)
    h = str(HOME)
    return "~" + s[len(h):] if s.startswith(h) else s


def dwidth(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in str(s))


def pad(s: str, width: int) -> str:
    s = str(s)
    return s + " " * max(0, width - dwidth(s))


def render_table(headers: list[str], rows: list[list[Any]]) -> str:
    cols = len(headers)
    widths = [dwidth(h) for h in headers]
    for r in rows:
        for i in range(cols):
            widths[i] = max(widths[i], dwidth(r[i]))
    out = ["  ".join(pad(h, widths[i]) for i, h in enumerate(headers)),
           "  ".join("-" * widths[i] for i in range(cols))]
    for r in rows:
        out.append("  ".join(pad(r[i], widths[i]) for i in range(cols)))
    return "\n".join(out)


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}GB"


def clip(s: str, n: int) -> str:
    s = str(s).replace("\n", " ").replace("\t", " ")
    return s if dwidth(s) <= n else s[: n - 1] + "…"


SIZE_SKIP_DIRS = {
    "node_modules", ".git", ".venv", "venv", "__pycache__", ".cache", "cache", "Caches",
    "logs", "log", "tmp", ".tmp", "workspaceStorage", "CachedData", "CachedExtensionVSIXs",
    "Code Cache", "GPUCache", "DawnGraphiteCache", "DawnWebGPUCache", "Crashpad",
    "Service Worker", "Session Storage", "Local Storage", "IndexedDB", "blob_storage",
    "Backups", "User/workspaceStorage",
}
SCAN_SKIP_DIRS = SIZE_SKIP_DIRS | {
    "history", "sessions", "shell-snapshots", "shell_snapshots", "statsig", "telemetry",
    "projects", "todos", "ide", "debug", "snapshots", "file-history", "paste-cache",
    "Crashpad", "sentry", "traces", "dump",
}


def walk_files(root: Path, skip: set[str], max_files: int = 200_000,
               max_depth: int = 12) -> Iterator[tuple[Path, int]]:
    """产出 (文件路径, 字节数)；不跟随符号链接，受目录黑名单与数量上限保护。"""
    count = 0
    base = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        if len(Path(dirpath).parts) - base > max_depth:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in skip]
        for fn in filenames:
            fp = Path(dirpath) / fn
            try:
                st = fp.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            count += 1
            if count > max_files:
                return
            yield fp, st.st_size


def dir_stats(root: Path, skip: set[str]) -> tuple[int, int]:
    size = n = 0
    for _, sz in walk_files(root, skip):
        size += sz
        n += 1
    return size, n


CONFIG_EXT = {".json", ".jsonc", ".toml", ".yaml", ".yml", ".md", ".mdc", ".txt", ".conf",
              ".cfg", ".ini", ".plist", ".env", ".sh", ".zsh", ".ps1", ".rules", ".lock"}
CONFIG_NAME_RE = re.compile(
    r"(?i)^(\.env.*|.*rc|config.*|settings.*|mcp.*|.*rules.*|AGENTS\.md|CLAUDE\.md|GEMINI\.md|"
    r"auth.*|credentials.*|installed-plugins.*|.*-config.*)$")


def config_stats(root: Path, cap: int = 2_000_000) -> tuple[int, int]:
    """估算「可迁移配置载荷」：配置型扩展名/文件名，且单文件 < cap。"""
    size = n = 0
    for fp, sz in walk_files(root, SCAN_SKIP_DIRS, max_files=20000, max_depth=8):
        if sz > cap:
            continue
        if fp.suffix.lower() in CONFIG_EXT or CONFIG_NAME_RE.match(fp.name):
            size += sz
            n += 1
    return size, n


def read_text(fp: Path, limit: int = 1_048_576) -> str | None:
    try:
        if fp.stat().st_size > limit:
            return None
        raw = fp.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


# --------------------------------------------------------------------------- #
# 密钥扫描（只报告前缀与长度）
# --------------------------------------------------------------------------- #

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("sk- 密钥", re.compile(r"\bsk-(?:ant-|proj-|live-)?[A-Za-z0-9_\-]{20,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}")),
    ("AWS AccessKey", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Groq key", re.compile(r"\bgsk_[A-Za-z0-9]{20,}")),
    ("HuggingFace token", re.compile(r"\bhf_[A-Za-z0-9]{25,}")),
    ("GitLab PAT", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}")),
    ("Stripe key", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("Bearer token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*")),
    ("私钥块", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("URL 内嵌口令", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s/:@]+:[^\s/@]{3,}@")),
    ("key=value 密钥",
     re.compile(r"(?i)\b([A-Za-z0-9_\-]*(?:api[_\-]?key|secret|token|password|passwd|"
                r"access[_\-]?key|private[_\-]?key|auth)[A-Za-z0-9_\-]*)\s*[:=]\s*[\"']?([^\s\"',;]{8,})")),
]
SECRET_NAME_RE = re.compile(r"(?i)(api[_\-]?key|secret|token|password|passwd|credential|auth)")


def is_placeholder(v: str) -> bool:
    v = v.strip().strip("\"'")
    if not v:
        return True
    low = v.lower()
    if re.match(r"^(\$\{.*\}|\{\{.*\}\}|<.*>|%.*%|\$[A-Za-z_][A-Za-z0-9_]*)$", v):
        return True
    if low in {"null", "none", "true", "false", "undefined", "changeme", "xxx", "xxxx", "todo", "n/a"}:
        return True
    return bool(re.search(r"(your|example|dummy|placeholder|redacted|\.\.\.|xxxx)", low))


def mask_value(v: str) -> str:
    s = v.strip().strip("\"'")
    m = re.match(r"^[A-Za-z0-9]{2,12}[-_]", s)
    prefix = m.group(0) if m else s[:3]
    return f"{prefix}***(len={len(s)})"


@dataclass
class Hit:
    kind: str
    where: str
    masked: str
    name: str = ""
    conf: str = "high"   # high：强特征（sk-/JWT/私钥/URL 口令…）；medium：key=value 启发式
    raw: str = ""        # 明文，仅用于 --secrets-out 落盘，绝不打印到终端


def scan_text(text: str, source: str) -> list[Hit]:
    hits: list[Hit] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line[:4000]
        for kind, pat in SECRET_PATTERNS:
            for m in pat.finditer(line):
                if kind == "key=value 密钥":
                    name, val = m.group(1), m.group(2)
                    if is_placeholder(val):
                        continue
                    hits.append(Hit(kind, f"{source}:{lineno}", mask_value(val), name, "medium", val))
                else:
                    val = m.group(0)
                    if is_placeholder(val):
                        continue
                    hits.append(Hit(kind, f"{source}:{lineno}", mask_value(val), raw=val))
    seen, uniq = set(), []
    for h in hits:
        k = (h.kind, h.where, h.masked)
        if k not in seen:
            seen.add(k)
            uniq.append(h)
    return uniq


def scan_path_secrets(target: Path, max_files: int = 300) -> list[Hit]:
    if target.is_file():
        t = read_text(target)
        return scan_text(t, target.name) if t else []
    hits: list[Hit] = []
    n = 0
    for fp, sz in walk_files(target, SCAN_SKIP_DIRS):
        if sz > 1_048_576:
            continue
        n += 1
        if n > max_files:
            break
        t = read_text(fp)
        if t is None:
            continue
        hits += scan_text(t, str(fp.relative_to(target)))
    return hits


def redact_line(line: str) -> tuple[str, bool]:
    """对 shell 行做脱敏；返回 (脱敏后文本, 是否含密钥)。"""
    risky = False

    def assign(m: re.Match[str]) -> str:
        nonlocal risky
        name, eq, val = m.group(1), m.group(2), m.group(3)
        if SECRET_NAME_RE.search(name) and not is_placeholder(val):
            risky = True
            return f"{name}{eq}{mask_value(val)}"
        return m.group(0)

    out = re.sub(r"([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)([^\s#;]+)", assign, line)
    for kind, pat in SECRET_PATTERNS:
        if kind == "key=value 密钥":
            continue

        def sub(m: re.Match[str]) -> str:
            nonlocal risky
            if is_placeholder(m.group(0)):
                return m.group(0)
            risky = True
            return mask_value(m.group(0))

        out = pat.sub(sub, out)
    return out, risky


# --------------------------------------------------------------------------- #
# 资产定义（macOS）
# --------------------------------------------------------------------------- #

# (adapter, category, compat, paths, note)
KNOWN_SPECS: list[tuple[str, str, str, list[str], str]] = [
    # 1. 全局 Agent 规范 / 提示词 / Skills / CLI Agent 配置
    ("claude-code", "agent", "partial", ["~/.claude", "~/.claude.json"],
     "settings / skills / commands / agents / plugins / hooks"),
    ("codex-cli", "agent", "partial", ["~/.codex"], "config.toml / AGENTS.md / prompts"),
    ("gemini-cli", "agent", "partial", ["~/.gemini"], "settings.json / GEMINI.md"),
    ("cursor", "agent", "partial", ["~/.cursor", "~/.cursorrules"], "mcp.json / rules / cli-config"),
    ("windsurf", "agent", "partial", ["~/.codeium", "~/.windsurfrules"], "Windsurf / Codeium"),
    ("trae", "agent", "partial", ["~/.trae", "~/.trae-cn"], "Trae 全局配置"),
    ("continue", "agent", "partial", ["~/.continue"], "config.yaml / rules"),
    ("aider", "agent", "partial", ["~/.aider", "~/.aider.conf.yml"], "Aider"),
    ("opencode", "agent", "partial", ["~/.opencode", "~/.config/opencode"], "OpenCode"),
    ("copilot", "agent", "partial", ["~/.copilot", "~/.config/github-copilot"], "GitHub Copilot"),
    ("zed", "agent", "partial", ["~/.config/zed"], "settings.json / tasks.json"),
    ("global-rules", "agent", "full",
     ["~/CLAUDE.md", "~/AGENTS.md", "~/GEMINI.md", "~/.github/copilot-instructions.md"],
     "家目录级全局规则文件"),
    # 2. MCP / 插件生态
    ("claude-desktop", "mcp", "partial",
     ["~/Library/Application Support/Claude", "~/Library/Application Support/Claude/claude_desktop_config.json"],
     "Claude Desktop（旧版数据目录）"),
    ("claude-desktop-3p", "mcp", "partial",
     ["~/Library/Application Support/Claude-3p"], "Claude Desktop 新版数据目录（含 claude_desktop_config.json + 会话缓存）"),
    ("vscode", "mcp", "partial",
     ["~/Library/Application Support/Code/User", "~/Library/Application Support/Code/User/settings.json",
      "~/Library/Application Support/Code/User/mcp.json", "~/.vscode"],
     "VS Code 用户配置 / MCP / 扩展"),
    ("vscode-insiders", "mcp", "partial", ["~/Library/Application Support/Code - Insiders/User"], "Insiders"),
    ("cursor-app", "mcp", "partial", ["~/Library/Application Support/Cursor/User"], "Cursor 应用配置"),
    ("trae-app", "mcp", "partial",
     ["~/Library/Application Support/Trae/User", "~/Library/Application Support/Trae CN"],
     "Trae 应用配置"),
    ("windsurf-app", "mcp", "partial", ["~/Library/Application Support/Windsurf/User"], "Windsurf 应用配置"),
    ("antigravity", "mcp", "partial", ["~/.antigravity", "~/.antigravity-zh"], "Antigravity"),
    ("codebuddy", "mcp", "partial", ["~/.codebuddy"], "CodeBuddy"),
    ("qoder", "mcp", "partial", ["~/.qoder", "~/.qodersec"], "Qoder"),
    ("kimi-code", "mcp", "partial", ["~/.kimi-code"], "Kimi Code"),
    ("qwen-code", "mcp", "partial", ["~/.qwen"], "Qwen Code"),
    ("workbuddy", "mcp", "partial", ["~/.workbuddy"], "WorkBuddy"),
    ("agents", "agent", "partial", ["~/.agents", "~/.agents-anywhere"], "Agents 目录"),
    ("cc-switch", "agent", "partial", ["~/.cc-switch"], "多供应商切换配置"),
    # 3. 网关 / 代理 / 隧道
    ("cloudflared", "gateway", "manual", ["~/.cloudflared"], "含隧道凭据，需重新登录"),
    ("frp", "gateway", "partial", ["~/.frp", "~/.frpc.ini", "~/.frpc.toml"], "frp 内网穿透"),
    ("ngrok", "gateway", "partial", ["~/.ngrok2", "~/.config/ngrok"], "ngrok"),
    ("ssh", "gateway", "manual", ["~/.ssh/config", "~/.ssh/config.d"], "仅 config，私钥不迁移"),
    ("litellm", "gateway", "partial", ["~/.config/litellm", "~/.litellm", "~/litellm_config.yaml"], "LiteLLM 网关"),
    ("ollama", "gateway", "manual", ["~/.ollama"], "仅配置，模型权重不迁移"),
    ("proxy-rules", "gateway", "partial",
     ["~/.config/clash", "~/.config/mihomo", "~/.config/sing-box", "~/.config/v2ray",
      "~/.config/privoxy", "~/.proxychains", "~/.proxychains.conf"], "代理规则 / 分流"),
    ("pkg-mirrors", "gateway", "partial",
     ["~/.npmrc", "~/.config/uv/uv.toml", "~/.config/pip/pip.conf", "~/.pip/pip.conf",
      "~/.cargo/config.toml", "~/.condarc"], "包管理器镜像 / 代理（常含 token）"),
    ("launchd", "gateway", "manual", ["~/Library/LaunchAgents"], "Windows 无对应物，需手工重建"),
]

AI_KEYWORDS = re.compile(
    r"(?i)(claude|anthropic|codex|openai|chatgpt|gemini|google[-_]?ai|cursor|trae|windsurf|"
    r"codeium|continue|copilot|aider|opencode|qwen|dashscope|kimi|moonshot|deepseek|zhipu|glm|"
    r"minimax|ollama|litellm|langchain|llm|agent|mcp|zed|qoder|codebuddy|antigravity|workbuddy|"
    r"zcode|dsh|harness|sheetagent|qmind|ai[-_]?completion|cc[-_]?switch|roo|cline|kilo|void|"
    r"tabnine|augment|openrouter|groq|mistral|xai|perplexity|whisper|comfy|lm[-_]?studio|"
    r"anythingllm|openclaw|claw)"
)

NOTABLE_RE = re.compile(
    r"(?i)(skill|command|agent|plugin|rule|prompt|hook|mcp|setting|config|key|auth|token|"
    r"credential|profile|model|provider|endpoint|gateway|proxy|tunnel)"
)
AUTO_BLACKLIST = re.compile(r"(?i)^(com\.apple\.|icloudmailagent$|.*\.launcher$)")


@dataclass
class Asset:
    adapter: str
    category: str
    compat: str
    path: Path
    kind: str = "file"
    size: int = 0
    nfiles: int = 0
    hits: list[Hit] = field(default_factory=list)
    note: str = ""
    auto: bool = False
    notable: list[str] = field(default_factory=list)
    cfg_size: int = 0
    cfg_files: int = 0


def notable_entries(d: Path, limit: int = 16) -> list[str]:
    out: list[str] = []
    try:
        entries = sorted(d.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return out
    for e in entries:
        if e.name in SCAN_SKIP_DIRS:
            continue
        try:
            if e.is_dir():
                n = sum(1 for _ in os.scandir(e))
                if NOTABLE_RE.search(e.name) or n <= 12:
                    out.append(f"{e.name}/({n})")
            elif NOTABLE_RE.search(e.name) or e.suffix.lower() in {
                    ".json", ".jsonc", ".toml", ".yaml", ".yml", ".md", ".conf", ".cfg", ".ini"}:
                out.append(e.name)
        except OSError:
            continue
        if len(out) >= limit:
            break
    return out


def collect_assets() -> tuple[list[Asset], list[str]]:
    assets: list[Asset] = []
    known_paths: set[str] = set()
    missing: list[str] = []

    for adapter, category, compat, paths, note in KNOWN_SPECS:
        found = False
        for p in paths:
            fp = expand(p)
            if not fp.exists():
                continue
            found = True
            known_paths.add(str(fp))
            a = Asset(adapter, category, compat, fp, "dir" if fp.is_dir() else "file", note=note)
            if fp.is_dir():
                a.size, a.nfiles = dir_stats(fp, SIZE_SKIP_DIRS)
                a.notable = notable_entries(fp)
                a.cfg_size, a.cfg_files = config_stats(fp)
            else:
                try:
                    a.size = fp.stat().st_size
                except OSError:
                    pass
                a.nfiles = 1
                a.cfg_size, a.cfg_files = a.size, 1
            a.hits = scan_path_secrets(fp)
            assets.append(a)
        if not found:
            missing.append(adapter)

    # 自动发现：~ 下的点目录、~/.config、Application Support 下命中 AI 关键词的目录
    for root in (HOME, HOME / ".config", APP_SUPPORT):
        if not root.is_dir():
            continue
        try:
            entries = list(root.iterdir())
        except OSError:
            continue
        for e in entries:
            if not e.is_dir() or str(e) in known_paths:
                continue
            if root is HOME and not e.name.startswith("."):
                continue
            if e.name in SCAN_SKIP_DIRS or not AI_KEYWORDS.search(e.name):
                continue
            if AUTO_BLACKLIST.search(e.name):
                continue
            known_paths.add(str(e))
            a = Asset(e.name.lstrip("."), "auto", "?", e, "dir", auto=True, note="自动发现")
            a.size, a.nfiles = dir_stats(e, SIZE_SKIP_DIRS)
            a.cfg_size, a.cfg_files = config_stats(e)
            a.notable = notable_entries(e)
            a.hits = scan_path_secrets(e)
            assets.append(a)

    assets.sort(key=lambda a: (a.category, a.adapter, str(a.path)))
    return assets, missing


# --------------------------------------------------------------------------- #
# MCP Servers
# --------------------------------------------------------------------------- #

MCP_FILENAME_RE = re.compile(
    r"(?i)(mcp.*\.(json|jsonc|ya?ml|toml)$|claude_desktop_config\.json$|^settings\.json$|"
    r"^config\.(json|ya?ml|toml)$|mcp_settings\.json$)"
)
MCP_KEYS = {"mcpservers", "mcp_servers", "context_servers", "servers", "mcp"}
SERVER_HINT_KEYS = {"command", "url", "args", "type", "serverurl", "httpurl", "transport", "env"}


def strip_jsonc(s: str) -> str:
    out: list[str] = []
    i, n, in_str = 0, len(s), False
    while i < n:
        c = s[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(s[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and s[i + 1] == "/":
            while i < n and s[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and s[i + 1] == "*":
            i += 2
            while i + 1 < n and not (s[i] == "*" and s[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_structured(fp: Path) -> Any:
    t = read_text(fp, 2_000_000)
    if t is None:
        return None
    suf = fp.suffix.lower()
    try:
        if suf in (".json", ".jsonc"):
            return json.loads(strip_jsonc(t))
        if suf in (".yaml", ".yml"):
            import yaml  # type: ignore
            return yaml.safe_load(t)
        if suf == ".toml":
            import tomllib
            return tomllib.loads(t)
    except Exception:
        return None
    return None


def find_mcp_servers(obj: Any) -> list[tuple[str, str, dict]]:
    found: list[tuple[str, str, dict]] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if not isinstance(k, str):   # YAML 可能把 yes/no/on/off 解析成 bool 键
                    continue
                p = f"{path}.{k}"
                if k.lower() in MCP_KEYS and isinstance(v, dict) and v:
                    if all(isinstance(x, dict)
                           and (SERVER_HINT_KEYS & {kk.lower() for kk in x if isinstance(kk, str)})
                           for x in v.values()):
                        for name, spec in v.items():
                            found.append((p, name, spec))
                        continue
                walk(v, p)
        elif isinstance(node, list):
            for idx, v in enumerate(node):
                walk(v, f"{path}[{idx}]")

    walk(obj, "$")
    return found


def summarize_server(spec: dict) -> dict:
    cmd = spec.get("command")
    url = spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl") or spec.get("endpoint")
    args = spec.get("args") if isinstance(spec.get("args"), list) else []
    env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
    notes: list[str] = []
    if cmd:
        if os.path.isabs(str(cmd)):
            notes.append("绝对路径命令")
        if os.path.basename(str(cmd)) in {"npx", "uvx", "node", "python", "python3", "uv",
                                          "bun", "deno", "pnpm", "yarn"}:
            notes.append("跨平台需适配")
        if not shutil.which(str(cmd)):
            notes.append("本机未找到")
    if any(isinstance(a, str) and a.startswith("/") and len(a) > 1 for a in args):
        notes.append("args 含绝对路径")
    secret_env = [k for k, v in env.items()
                  if isinstance(v, str) and not is_placeholder(v)
                  and (SECRET_NAME_RE.search(k) or any(p.search(v) for _, p in SECRET_PATTERNS))]
    if secret_env:
        notes.append(f"env 含密钥 {len(secret_env)} 项")
    target = str(cmd) if cmd else (str(url) if url else "(未声明)")
    if cmd and args:
        target += " " + " ".join(str(a) for a in args[:2])
    return {
        "target": clip(target, 58),
        "env_keys": ",".join(env.keys()) or "-",
        "secret_env": secret_env,
        "env_values": {k: v for k, v in env.items() if isinstance(v, str)},
        "notes": "; ".join(notes) or "OK",
        "remote": bool(url and not cmd),
    }


CATALOG_PATH_RE = re.compile(
    r"(?i)(marketplace|/plugins/|executor-plugins|external_plugins|SharedClientCache|/connectors/)")


def collect_mcp(assets: list[Asset]) -> list[dict]:
    roots = [a.path for a in assets if a.path.is_dir()]
    candidates: dict[str, Path] = {}
    for a in assets:
        if a.path.is_file():
            candidates[str(a.path)] = a.path
    for root in roots:
        for fp, sz in walk_files(root, SCAN_SKIP_DIRS, max_files=8000, max_depth=6):
            if sz <= 2_000_000 and MCP_FILENAME_RE.search(fp.name):
                candidates[str(fp)] = fp

    rows: list[dict] = []
    for fp in sorted(candidates.values(), key=lambda p: str(p)):
        scope = "catalog" if CATALOG_PATH_RE.search(str(fp)) else "user"
        obj = load_structured(fp)
        if obj is None:
            t = read_text(fp, 2_000_000) or ""
            if re.search(r"(?i)mcpServers|context_servers|mcp_servers", t):
                rows.append({"config": short(fp), "name": "(解析失败)", "kind": "?", "scope": scope,
                             "target": "-", "env_keys": "-", "notes": "含 MCP 字段但无法解析，需人工确认"})
            continue
        servers = find_mcp_servers(obj)
        if not servers:
            continue
        for _, name, spec in servers:
            if not isinstance(spec, dict):
                continue
            s = summarize_server(spec)
            rows.append({"config": short(fp), "name": name, "scope": scope,
                         "kind": "remote" if s["remote"] else "local",
                         "target": s["target"], "env_keys": clip(s["env_keys"], 40),
                         "notes": s["notes"], "secret_env": s["secret_env"],
                         "env_values": s["env_values"]})
    return rows


# --------------------------------------------------------------------------- #
# Shell / 隧道 / launchd
# --------------------------------------------------------------------------- #

SHELL_FILES = ["~/.zshrc", "~/.zprofile", "~/.zshenv", "~/.bashrc", "~/.bash_profile",
               "~/.profile", "~/.config/fish/config.fish"]
SHELL_KW = re.compile(
    r"(?i)(anthropic|claude|openai|codex|gemini|google_api|deepseek|moonshot|kimi|qwen|"
    r"dashscope|zhipu|glm|minimax|xai|grok|groq|mistral|ollama|litellm|openrouter|hugging|"
    r"hf_|azure_openai|api_key|api_base|base_url|token|proxy|socks|mcp|llm|agent)"
)


def collect_shell() -> tuple[list[dict], list[dict]]:
    rows: list[dict] = []
    blocks: list[dict] = []
    for f in SHELL_FILES:
        fp = expand(f)
        if not fp.is_file():
            continue
        t = read_text(fp)
        if t is None:
            continue
        marker = None
        for lineno, line in enumerate(t.splitlines(), 1):
            s = line.strip()
            if s.startswith("# >>>"):
                marker = s
                blocks.append({"file": short(fp), "line": lineno, "marker": s})
            elif s.startswith("# <<<"):
                marker = None
                continue
            if not SHELL_KW.search(line):
                continue
            if s.startswith("#") and not marker:
                continue
            masked, risky = redact_line(line)
            rows.append({"file": short(fp), "line": lineno, "text": clip(masked, 110),
                         "risk": "密钥" if risky else "-", "in_block": bool(marker), "raw": line})
    return rows, blocks


def parse_ssh_config(fp: Path) -> list[dict]:
    t = read_text(fp)
    if t is None:
        return []
    hosts: list[dict] = []
    cur: dict | None = None
    for line in t.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split(None, 1)
        key = parts[0].lower()
        val = parts[1] if len(parts) > 1 else ""
        if key in ("host", "match", "include"):
            cur = {"block": f"{parts[0]} {val}", "opts": []}
            hosts.append(cur)
        elif cur is not None and key in {"hostname", "user", "port", "proxyjump", "proxycommand",
                                         "identityfile", "localforward", "remoteforward"}:
            cur["opts"].append(f"{key} {val}")
    return hosts


LAUNCHD_KW = re.compile(r"(?i)(proxy|tunnel|frp|ngrok|cloudflared|ssh|bridge|gateway)")


def collect_launchd() -> list[dict]:
    import plistlib
    rows: list[dict] = []
    d = HOME / "Library" / "LaunchAgents"
    if not d.is_dir():
        return rows
    for fp in sorted(d.glob("*.plist")):
        try:
            data = plistlib.loads(fp.read_bytes())
        except Exception:  # noqa: BLE001
            continue
        blob = json.dumps(data, default=str, ensure_ascii=False)
        if not (AI_KEYWORDS.search(blob) or LAUNCHD_KW.search(blob) or AI_KEYWORDS.search(fp.name)):
            continue
        args = data.get("ProgramArguments") or ([data["Program"]] if data.get("Program") else [])
        arg_str, risky = redact_line(" ".join(str(a) for a in args))
        env = data.get("EnvironmentVariables") or {}
        rows.append({"label": data.get("Label", fp.stem), "file": short(fp),
                     "program": clip(arg_str, 76), "env_keys": ",".join(env) or "-",
                     "risk": "内嵌口令" if risky else "-",
                     "raw_args": " ".join(str(a) for a in args),
                     "env_values": {k: str(v) for k, v in env.items()}})
    return rows


GATEWAY_KEY_RE = re.compile(r"(?i)(base_url|api_base|api_host|endpoint|_url$|host$|proxy)")
GATEWAY_EXT = {".json", ".jsonc", ".toml", ".yaml", ".yml", ".env", ".conf", ".cfg", ".ini", ""}


def collect_gateway(assets: list[Asset]) -> list[dict]:
    """找出 AI 工具里指向中转/自建网关的端点（只保留主机名，不回显账号口令）。"""
    from urllib.parse import urlsplit
    files: list[Path] = [a.path for a in assets if a.path.is_file()]
    for a in assets:
        if not a.path.is_dir():
            continue
        n = 0
        for fp, sz in walk_files(a.path, SCAN_SKIP_DIRS, max_files=4000, max_depth=5):
            if sz <= 512_000 and fp.suffix.lower() in GATEWAY_EXT and not CATALOG_PATH_RE.search(str(fp)):
                files.append(fp)
                n += 1
                if n >= 120:
                    break

    rows: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(fp: Path, key: str, url: str) -> None:
        host = urlsplit(url).hostname or url
        if (key, host) not in seen:
            seen.add((key, host))
            rows.append({"file": short(fp), "key": key, "host": host, "url": url})

    for fp in files:
        obj = load_structured(fp) if fp.suffix.lower() in (".json", ".jsonc", ".toml", ".yaml", ".yml") else None
        if obj is None:
            t = read_text(fp, 512_000) or ""
            for m in re.finditer(r"(?im)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*[\"']?(https?://[^\s\"',]+)", t):
                if GATEWAY_KEY_RE.search(m.group(1)):
                    add(fp, m.group(1), m.group(2))
            continue

        def walk(node: Any) -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    if isinstance(k, str) and isinstance(v, str) and v.startswith("http") and GATEWAY_KEY_RE.search(k):
                        add(fp, k, v)
                    else:
                        walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)

        walk(obj)
    return rows


# --------------------------------------------------------------------------- #
# 运行时清单
# --------------------------------------------------------------------------- #

RUNTIME_CMDS: list[tuple[str, str, list[str]]] = [
    ("Homebrew formula", "plain", ["brew", "list", "--formula"]),
    ("Homebrew cask", "plain", ["brew", "list", "--cask"]),
    ("npm -g", "npm", ["npm", "ls", "-g", "--depth=0"]),
    ("uv tool", "uv", ["uv", "tool", "list"]),
    ("pipx", "plain", ["pipx", "list", "--short"]),
    ("cargo", "cargo", ["cargo", "install", "--list"]),
    ("conda env", "plain", ["conda", "env", "list"]),
    ("VS Code 扩展", "plain", ["code", "--list-extensions"]),
    ("Cursor 扩展", "plain", ["cursor", "--list-extensions"]),
    ("Windsurf 扩展", "plain", ["windsurf", "--list-extensions"]),
    ("Trae 扩展", "plain", ["trae", "--list-extensions"]),
]


def run_cmd(cmd: list[str], timeout: int = 45) -> str | None:
    if not shutil.which(cmd[0]):
        return None
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return f"__ERROR__ {e}"
    return (p.stdout or "") + (p.stderr or "")


def parse_runtime(kind: str, out: str) -> list[str]:
    items: list[str] = []
    for raw in out.splitlines():
        line = re.sub(r"^[\s│├└─┌┐┘┤┬┴┼]+", "", raw).strip()
        if not line or line.startswith("#") or line.startswith("__ERROR__"):
            continue
        if kind == "cargo" and not re.match(r"^\S+\s+v\d", line):
            continue
        if kind == "uv" and not re.match(r"^\S+\s+v?\d", line):
            continue
        if kind == "npm" and "@" not in line:
            continue
        items.append(line.split()[0])
    return items


def collect_runtime() -> list[dict]:
    rows: list[dict] = []
    for label, kind, cmd in RUNTIME_CMDS:
        out = run_cmd(cmd)
        if out is None:
            rows.append({"eco": label, "count": "-", "ai": "(未安装该工具)", "status": "missing"})
            continue
        if out.startswith("__ERROR__"):
            rows.append({"eco": label, "count": "-", "ai": clip(out, 50), "status": "error"})
            continue
        items = parse_runtime(kind, out)
        ai = [i for i in items if AI_KEYWORDS.search(i)]
        rows.append({"eco": label, "count": len(items), "ai": ", ".join(ai[:14]) or "-",
                     "status": "ok", "items": items})
    return rows


# --------------------------------------------------------------------------- #
# 项目级规则（可选）
# --------------------------------------------------------------------------- #

PROJECT_FILE_RE = re.compile(
    r"(?i)^(CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.aider\.conf\.yml|"
    r"copilot-instructions\.md|\.mcp\.json|mcp\.json|settings\.json)$")
PROJECT_DIRS = {".cursor", ".claude", ".codex", ".gemini", ".github", ".vscode", ".continue",
                ".trae", ".windsurf", ".agents"}


def scan_project(root: Path) -> list[str]:
    out: set[str] = set()
    base = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        dp = Path(dirpath)
        if len(dp.parts) - base >= 4:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in SIZE_SKIP_DIRS]
        for fn in filenames:
            if PROJECT_FILE_RE.match(fn):
                out.add(str(dp / fn))
        for d in list(dirnames):
            if d in PROJECT_DIRS:
                for sub in (dp / d).rglob("*"):
                    if sub.is_file() and sub.suffix.lower() in {
                            ".md", ".mdc", ".json", ".jsonc", ".yaml", ".yml", ".toml"}:
                        out.add(str(sub))
    return sorted(out)


# --------------------------------------------------------------------------- #
# 主流程
# --------------------------------------------------------------------------- #

OTHER_SENSITIVE = [
    ("~/.aws/credentials", "AWS 凭据"),
    ("~/.ssh/id_*", "SSH 私钥"),
    ("~/.npmrc", "npm token / 代理"),
    ("~/.netrc", "HTTP 凭据"),
    ("~/.docker/config.json", "镜像仓库凭据"),
    ("~/.config/gh/hosts.yml", "GitHub CLI token"),
    ("~/.kube/config", "K8s 凭据"),
    ("~/.gitconfig", "Git 身份"),
]


def write_secrets_dump(path: Path, assets: list[Asset], mcp_rows: list[dict], gateway_rows: list[dict],
                       shell_rows: list[dict], launchd_rows: list[dict]) -> int:
    """把敏感数据（明文）写入文本文件，权限 0600。返回写入条目数。内容绝不回显终端。"""
    from datetime import datetime

    lines: list[str] = [
        "# ai-porter 敏感数据清单（明文）",
        f"# 生成时间: {datetime.now().isoformat(timespec='seconds')}",
        f"# 主机: {platform.node()}  用户: {os.environ.get('USER', '?')}  HOME: {HOME}",
        "# 警告: 本文件包含明文密钥与网关凭据，仅供本机查看 / 后续迁移使用。",
        "# 严禁提交到任何 Git 仓库或上传云端；用完建议删除或移入加密卷。",
        "",
        "[1] 密钥命中",
    ]
    n = 0
    for a in assets:
        if not a.hits:
            continue
        lines.append(f"\n## {short(a.path)}  (adapter={a.adapter})")
        for h in a.hits:
            lines.append(f"- {h.where} | {h.kind} | 置信度={h.conf} | 建议变量名={h.name or '-'}")
            lines.append(f"    {h.raw}")
            n += 1

    lines.append("\n[2] MCP server 环境变量（用户级）")
    for r in mcp_rows:
        if r.get("scope") != "user" or not r.get("env_values"):
            continue
        lines.append(f"\n## {r['config']} :: {r['name']}")
        for k, v in r["env_values"].items():
            lines.append(f"- {k} = {v}")
            n += 1

    lines.append("\n[3] 网关 / 中转端点（完整 URL）")
    for r in gateway_rows:
        lines.append(f"- {r['file']} :: {r['key']} = {r['url']}")
        n += 1

    lines.append("\n[4] Shell 环境变量原文")
    for r in shell_rows:
        lines.append(f"- {r['file']}:{r['line']}  {r['raw'].strip()}")
        n += 1

    lines.append("\n[5] launchd 守护进程（完整命令与环境变量）")
    for r in launchd_rows:
        lines.append(f"\n## {r['label']}  ({r['file']})")
        lines.append(f"- 命令: {r['raw_args']}")
        for k, v in r["env_values"].items():
            lines.append(f"- env {k} = {v}")
        n += 1

    lines.append("\n[6] 其他高敏文件路径（未读取内容）")
    for pat, desc in OTHER_SENSITIVE:
        base = expand(pat)
        hits = sorted(base.parent.glob(base.name)) if "*" in pat else [base]
        hits = [h for h in hits if h.exists()]
        if hits:
            lines.append(f"- {desc}: {', '.join(str(h) for h in hits)}")

    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(path, 0o600)
    return n


def main() -> int:
    ap = argparse.ArgumentParser(description="ai-porter Phase 0 只读探针")
    ap.add_argument("--json", dest="json_out", help="把结构化结果写入该文件（不含任何明文密钥）")
    ap.add_argument("--secrets-out", nargs="?", const="", default=None,
                    help="把敏感数据以明文写入文本文件（0600）；不带路径时写入 ~/.ai-porter/sensitive/")
    ap.add_argument("--no-runtime", action="store_true", help="跳过包管理器 / 扩展清单")
    ap.add_argument("--project", action="append", default=[], help="额外扫描项目级规则文件（可重复）")
    ap.add_argument("--show-files", action="store_true", help="列出每个目录的关键子项")
    args = ap.parse_args()

    assets, missing = collect_assets()
    mcp_rows = collect_mcp(assets)
    shell_rows, shell_blocks = collect_shell()
    launchd_rows = collect_launchd()
    gateway_rows = collect_gateway(assets)
    runtime_rows = [] if args.no_runtime else collect_runtime()
    ssh_hosts = parse_ssh_config(expand("~/.ssh/config"))
    project_files: list[str] = []
    for p in args.project:
        rp = expand(p)
        if rp.is_dir():
            project_files += scan_project(rp)

    secrets_path: Path | None = None
    secrets_count = 0
    if args.secrets_out is not None:
        from datetime import datetime
        secrets_path = (Path(args.secrets_out).expanduser() if args.secrets_out
                        else HOME / ".ai-porter" / "sensitive"
                        / f"ai-porter-secrets-{datetime.now():%Y%m%d-%H%M%S}.txt")
        secrets_count = write_secrets_dump(secrets_path, assets, mcp_rows, gateway_rows,
                                           shell_rows, launchd_rows)

    bar = "═" * 78
    print(bar)
    print("ai-porter 探针 · 只读扫描（不修改任何文件，密钥仅显示前缀）")
    print(bar)
    print(f"主机  : {platform.node()} | {platform.system()} {platform.release()} | {platform.machine()}")
    print(f"用户  : {os.environ.get('USER', '?')} | HOME={HOME} | SHELL={os.environ.get('SHELL', '?')}")

    # 1. 资产总览
    print("\n【1】资产总览（配置载荷 = 估算的可迁移配置体积，不含缓存/会话/二进制）")
    rows = []
    for a in assets:
        high = sum(1 for h in a.hits if h.conf == "high")
        rows.append([a.category, a.adapter, clip(short(a.path), 52), a.kind,
                     human(a.size), human(a.cfg_size), a.cfg_files,
                     f"{high}/{len(a.hits) - high}" if a.hits else "-", a.compat])
    print(render_table(["类别", "适配器", "路径", "类型", "总大小", "配置载荷", "配置文件",
                        "密钥 高/中", "兼容"], rows))

    if args.show_files:
        print("\n【1b】目录关键子项")
        for a in assets:
            if a.notable:
                print(f"  {short(a.path)}: {', '.join(a.notable)}")

    # 2. MCP
    user_mcp = [r for r in mcp_rows if r.get("scope") == "user"]
    catalog_mcp = [r for r in mcp_rows if r.get("scope") == "catalog"]
    print(f"\n【2】MCP Servers（用户配置 {len(user_mcp)} 个；插件/市场目录 {len(catalog_mcp)} 个，不迁移）")
    if user_mcp:
        print(render_table(["配置文件", "server", "类型", "command / url", "env 键", "可移植性"],
                           [[r["config"], clip(r["name"], 26), r["kind"], r["target"],
                             r["env_keys"], r["notes"]] for r in user_mcp]))
    else:
        print("  未发现用户级 MCP 配置")
    if catalog_mcp:
        by_file: dict[str, int] = {}
        for r in catalog_mcp:
            by_file[r["config"]] = by_file.get(r["config"], 0) + 1
        print(f"  插件/市场目录中的 MCP 定义（随插件重装，不打包）: {len(by_file)} 个文件")
        for f, n in sorted(by_file.items(), key=lambda kv: -kv[1])[:8]:
            print(f"    - {clip(f, 90)}: {n} 个")

    # 3. Shell
    print(f"\n【3】Shell 中的 AI / Proxy 环境变量（{len(shell_rows)} 行）")
    if shell_rows:
        print(render_table(["文件", "行", "内容（已脱敏）", "风险"],
                           [[r["file"], r["line"], r["text"], r["risk"]] for r in shell_rows]))
    if shell_blocks:
        print("  已有标记块: " + "; ".join(f"{b['file']}:{b['line']} {b['marker']}" for b in shell_blocks))
    else:
        print("  未发现 # >>> ... >>> 标记块（ai-porter 将在导出时建立自己的标记块）")

    # 4. 网关 / 隧道 / 代理 / SSH
    print(f"\n【4】网关 / 中转端点 / 隧道 / SSH（端点 {len(gateway_rows)} 个，只显示主机名）")
    if gateway_rows:
        print(render_table(["配置文件", "键", "主机"],
                           [[r["file"], clip(r["key"], 34), r["host"]] for r in gateway_rows]))
    if ssh_hosts:
        print(render_table(["ssh config 块", "关键指令"],
                           [[h["block"], clip("; ".join(h["opts"]) or "-", 70)] for h in ssh_hosts]))
    else:
        print("  ~/.ssh/config 不存在或为空")
    for name in ("~/.cloudflared", "~/.frp", "~/.ngrok2", "~/.config/clash", "~/.config/mihomo"):
        fp = expand(name)
        if fp.exists():
            if fp.is_dir():
                sz, n = dir_stats(fp, SIZE_SKIP_DIRS)
                print(f"  {short(fp)}: {n} 个文件, {human(sz)}")
            else:
                print(f"  {short(fp)}: {human(fp.stat().st_size)}")

    # 5. launchd
    print(f"\n【5】launchd 守护进程（AI/代理/隧道相关 {len(launchd_rows)} 个，Windows 需手工重建）")
    if launchd_rows:
        print(render_table(["Label", "启动命令（已脱敏）", "env 键", "风险"],
                           [[r["label"], r["program"], clip(r["env_keys"], 24), r["risk"]]
                            for r in launchd_rows]))

    # 6. 运行时
    if runtime_rows:
        print("\n【6】运行时与依赖清单")
        print(render_table(["生态", "数量", "AI 相关项"],
                           [[r["eco"], r["count"], clip(r["ai"], 60)] for r in runtime_rows]))

    # 7. 项目级
    if project_files:
        print(f"\n【7】项目级规则文件（{len(project_files)} 个）")
        for f in project_files[:60]:
            print("  " + short(Path(f)))
        if len(project_files) > 60:
            print(f"  … 另有 {len(project_files) - 60} 个")

    # 8. 其他高敏
    print("\n【8】其他高敏文件（仅检查存在性，不在默认迁移范围）")
    for pat, desc in OTHER_SENSITIVE:
        hits = sorted(expand(pat).parent.glob(expand(pat).name)) if "*" in pat else [expand(pat)]
        hits = [h for h in hits if h.exists()]
        print(f"  {'✔' if hits else '·'} {desc:<18} {', '.join(short(h) for h in hits) or '不存在'}")

    # 9. 汇总
    total_size = sum(a.size for a in assets)
    total_cfg = sum(a.cfg_size for a in assets)
    total_cfg_files = sum(a.cfg_files for a in assets)
    total_hits = sum(len(a.hits) for a in assets)
    high_hits = sum(1 for a in assets for h in a.hits if h.conf == "high")
    risky = [a for a in assets if a.hits]
    compat_count: dict[str, int] = {}
    for a in assets:
        compat_count[a.compat] = compat_count.get(a.compat, 0) + 1
    print("\n【9】汇总")
    print(f"  资产 {len(assets)} 项 / 总计 {human(total_size)}；可迁移配置载荷约 {human(total_cfg)}（{total_cfg_files} 个配置文件）")
    print(f"  密钥命中 {total_hits} 处（高置信 {high_hits} / 启发式 {total_hits - high_hits}），涉及 {len(risky)} 个资产")
    print("  兼容度分布: " + ", ".join(f"{k}={v}" for k, v in sorted(compat_count.items())))
    if risky:
        print("  含密钥的资产（高置信优先）:")
        for a in sorted(risky, key=lambda x: -sum(1 for h in x.hits if h.conf == "high")):
            hi = sum(1 for h in a.hits if h.conf == "high")
            kinds = sorted({h.kind for h in a.hits if h.conf == "high"}) or sorted({h.kind for h in a.hits})
            print(f"    - {short(a.path)}  高置信 {hi} / 启发式 {len(a.hits) - hi}  [{', '.join(kinds)}]")
    top_cfg = sorted(assets, key=lambda a: -a.cfg_size)[:8]
    print("  配置载荷最大的资产: " + ", ".join(f"{short(a.path)}({human(a.cfg_size)})" for a in top_cfg))
    if missing:
        print("  未安装/未发现的已知工具: " + ", ".join(missing))
    manual: list[str] = []
    if launchd_rows:
        manual.append(f"launchd 守护进程 {len(launchd_rows)} 个（Windows 需改 Task Scheduler/WSL systemd）")
    if any(h.get("risk") == "内嵌口令" for h in launchd_rows):
        manual.append("代理 URL 内嵌账号口令（建议先轮换，再以 vault 模式迁移）")
    if expand("~/.ssh/config").exists():
        manual.append("SSH 私钥不迁移（~/.ssh/id_rsa 需重新生成/拷贝）")
    if expand("~/.ollama").exists():
        manual.append("Ollama 模型权重不迁移")
    if any(r["eco"].startswith("Homebrew") and r["status"] == "ok" for r in runtime_rows):
        manual.append("Homebrew 包需在 Windows 用 winget/scoop 重装")
    if manual:
        print("  需手动处理:")
        for m in manual:
            print(f"    - {m}")

    if args.json_out:
        def scrub(row: dict, drop: tuple[str, ...]) -> dict:
            return {k: v for k, v in row.items() if k not in drop}

        result = {
            "host": {"node": platform.node(), "system": platform.system(),
                     "release": platform.release(), "machine": platform.machine(),
                     "user": os.environ.get("USER"), "home": str(HOME),
                     "shell": os.environ.get("SHELL")},
            "assets": [{"adapter": a.adapter, "category": a.category, "compat": a.compat,
                        "path": short(a.path), "kind": a.kind, "size": a.size, "files": a.nfiles,
                        "cfg_size": a.cfg_size, "cfg_files": a.cfg_files,
                        "auto": a.auto, "note": a.note, "notable": a.notable,
                        "secret_hits": [{"kind": h.kind, "where": h.where, "masked": h.masked,
                                         "name": h.name, "conf": h.conf} for h in a.hits]}
                       for a in assets],
            "mcp_servers": [scrub(r, ("env_values",)) for r in mcp_rows],
            "gateway_endpoints": [scrub(r, ("url",)) for r in gateway_rows],
            "shell": [scrub(r, ("raw",)) for r in shell_rows],
            "shell_blocks": shell_blocks,
            "ssh_hosts": ssh_hosts,
            "launchd": [scrub(r, ("raw_args", "env_values")) for r in launchd_rows],
            "runtime": [{k: v for k, v in r.items() if k != "items"} for r in runtime_rows],
            "project_files": project_files,
            "missing_adapters": missing,
        }
        Path(args.json_out).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n结构化结果已写入 {args.json_out}（不含明文密钥）")
    if secrets_path:
        print(f"\n敏感数据清单（明文）已写入 {secrets_path}  [{secrets_count} 条，权限 0600]")
        print("  ⚠ 该文件位于仓库之外，切勿提交或上传；用完建议删除")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
