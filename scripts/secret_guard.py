#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""提交前密钥闸门：扫描暂存区（或指定文件），命中即拒绝提交。

零依赖，可直接作为 git pre-commit hook 运行：
    git config core.hooksPath .githooks
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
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
    ("私钥块", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("URL 内嵌口令", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s/:@]+:[^\s/@]{3,}@")),
]

BLOCKED_NAMES = re.compile(
    r"(?i)(^|/)(\.env(\..*)?|.*secrets?.*\.(txt|json|ya?ml)|id_(rsa|ed25519)|.*\.(pem|key|p12|aip|bundle))$")
PLACEHOLDER_RE = re.compile(r"^(\$\{.*\}|\{\{.*\}\}|<.*>|%.*%|\$[A-Za-z_][A-Za-z0-9_]*)$")

# 测试夹具必须使用「格式真实、值无效」的假密钥，因此允许显式豁免：
# 仅限 tests/ 与 scripts/ 下的文件，且文件内必须带下面这行标记（便于 code review 审计）。
ALLOW_MARKER = "ai-porter-secret-guard: allow-fixture"
ALLOW_MARKER_RE = re.compile(rf"(?m)^\s*#\s*{re.escape(ALLOW_MARKER)}\s*$")
ALLOW_DIRS = ("tests/", "scripts/")


def is_exempt(name: str, text: str) -> bool:
    """豁免必须同时满足：文件在 tests/ 或 scripts/ 下，且含独立成行的标记注释。

    只认注释行（而不是任意出现该字符串），避免文件靠内嵌字符串自我豁免。
    """
    normalized = name.replace("\\", "/")
    return normalized.startswith(ALLOW_DIRS) and bool(ALLOW_MARKER_RE.search(text))


def is_placeholder(value: str) -> bool:
    v = value.strip().strip("\"'")
    if not v or PLACEHOLDER_RE.match(v):
        return True
    return bool(re.search(r"(your|example|dummy|placeholder|redacted|xxxx)", v.lower()))


def mask(value: str) -> str:
    s = value.strip().strip("\"'")
    m = re.match(r"^[A-Za-z0-9]{2,12}[-_]", s)
    return f"{(m.group(0) if m else s[:3])}***(len={len(s)})"


def staged_files() -> list[str]:
    out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
                         capture_output=True, text=True)
    return [line.strip() for line in out.stdout.splitlines() if line.strip()]


def main() -> int:
    files = sys.argv[1:] or staged_files()
    problems: list[tuple[str, str]] = []
    exempt: list[str] = []
    for name in files:
        if BLOCKED_NAMES.search(name):
            problems.append((name, "文件名命中敏感模式"))
        path = Path(name)
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if is_exempt(name, text):
            exempt.append(name)
            continue
        for kind, pat in PATTERNS:
            hit = next((m.group(0) for m in pat.finditer(text) if not is_placeholder(m.group(0))), None)
            if hit:
                problems.append((name, f"{kind}: {mask(hit)}"))

    if not problems:
        print(f"secret-guard: {len(files)} 个文件通过检查"
              + (f"（其中 {len(exempt)} 个测试夹具文件已显式豁免）" if exempt else ""))
        return 0
    print("secret-guard: 检测到疑似敏感内容，已阻止提交：", file=sys.stderr)
    for name, reason in problems:
        print(f"  - {name}: {reason}", file=sys.stderr)
    print("若确为误报，请改用占位符（如 {{ENV_VAR}}）或把文件移出仓库。", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
