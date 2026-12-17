#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成合成 AI 环境（fixture HOME），用于隔离测试。

所有密钥都是「格式真实、值无效」的假值，绝不使用真实凭据。
build_fixture() 返回 {名称: 假密钥}，测试据此断言 bundle 内不出现任何明文。

用法：
    python3 scripts/make_fixture_home.py --root /tmp/aip-lab/home
"""
# ai-porter-secret-guard: allow-fixture
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

# 格式真实、值无效的假密钥
FAKE: dict[str, str] = {
    "anthropic_token": "sk-ant-api03-FAKE0123456789abcdefghijklmnop",
    "openai_key": "sk-FAKE0123456789abcdefghijklmnop",
    "github_token": "ghp_FAKE0123456789abcdefghijklmnopqrstuv",
    "aws_key": "AKIAFAKE0123456789AB",
    "hf_token": "hf_FAKE0123456789abcdefghijkl",
    "jwt": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJmYWtlLXVzZXIifQ.FAKE0123456789abcdefghij",
    "private_key_block": "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYMATERIAL0123456789\n-----END OPENSSH PRIVATE KEY-----",
    "proxy_url_creds": "http://fakeuser:fakepass@10.0.0.1:8080",
    "generic_api_key": "ak_live_FAKE0123456789abcdef",
}

# 文档里的示例值：不应被脱敏（否则说明误伤了文档）
DOC_EXAMPLE = "demo-key-0123456789abcdef"


def _write(path: Path, content: str | bytes, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    if mode is not None:
        path.chmod(mode)


def _json(path: Path, obj: object, mode: int | None = None) -> None:
    _write(path, json.dumps(obj, ensure_ascii=False, indent=2) + "\n", mode)


def build_fixture(root: Path) -> dict[str, str]:
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    home = str(root)
    f = FAKE

    # ---- Claude Code ---------------------------------------------------- #
    _json(root / ".claude" / "settings.json", {
        "env": {
            "ANTHROPIC_AUTH_TOKEN": f["anthropic_token"],
            "ANTHROPIC_BASE_URL": "https://api.example.com",
            "API_TIMEOUT_MS": "300000",
            "CLAUDE_CODE_MAX_CONTEXT_TOKENS": "1048576",
        },
        "hooks": {"Stop": [{"command": f"{home}/.claude/hooks/notify.sh"}]},
        "extraKnownMarketplaces": {
            "fake-local": {"source": {"source": "directory", "path": f"{home}/.claude/plugins/fake"}}
        },
    })
    _write(root / ".claude" / "CLAUDE.md", "# 全局规范\n\n- 回答用中文\n")
    _write(root / ".claude" / "skills" / "demo" / "SKILL.md",
           "# Demo Skill\n\n示例配置（不要脱敏）：\n\n```bash\napi_key = \"" + DOC_EXAMPLE + "\"\n```\n")
    _write(root / ".claude" / "commands" / "hello.md", "打个招呼。\n")
    _write(root / ".claude" / "hooks" / "notify.sh", "#!/bin/sh\necho done\n", 0o755)
    _json(root / ".claude" / "projects" / "should-not-export.json", {"secret": f["openai_key"]})
    _json(root / ".claude.json", {
        "numStartups": 3,
        "mcpServers": {
            "demo": {
                "command": "/opt/homebrew/bin/npx",
                "args": ["-y", "@fake/mcp", f"{home}/code"],
                "env": {"DEMO_KEY": f["openai_key"]},
            }
        },
        "projects": {f"{home}/code/proj-a": {"history": ["x"]}, f"{home}/code/proj-b": {}},
    })

    # ---- Codex CLI ------------------------------------------------------ #
    _write(root / ".codex" / "config.toml", f"""model = "gpt-fake"
notify = ["{home}/.codex/bin/notify.sh", "turn-ended"]

[mcp_servers.demo]
command = "/opt/homebrew/bin/npx"
args = ["-y", "@fake/mcp-server", "{home}/code/data"]
env = {{ DEMO_API_KEY = "{f['generic_api_key']}" }}

[mcp_servers.local]
command = "{home}/.local/bin/server"
args = []
""")
    _write(root / ".codex" / "AGENTS.md", "# Codex 全局规范\n")
    _write(root / ".codex" / "skills" / "demo" / "SKILL.md", "# Codex Demo Skill\n")
    _write(root / ".codex" / "skills" / "demo" / "big.bin", b"\x00" * (3 * 1024 * 1024))
    _json(root / ".codex" / "auth.json", {"tokens": {"access_token": f["jwt"]}}, 0o600)

    # ---- Cursor / Gemini / Continue / Trae ------------------------------ #
    _json(root / ".cursor" / "mcp.json", {
        "mcpServers": {"demo": {"command": "npx", "args": ["-y", "@fake/mcp"],
                                "env": {"AWS_ACCESS_KEY_ID": f["aws_key"]}}}
    })
    _write(root / ".cursor" / "rules" / "demo.mdc", "---\ndescription: demo\n---\n\n规则正文\n")
    _json(root / ".gemini" / "settings.json", {
        "mcpServers": {"demo": {"command": "python3", "args": [f"{home}/.gemini/mcp.py"],
                                "env": {"GEMINI_KEY": f["hf_token"]}}}
    })
    _write(root / ".continue" / "config.yaml", f"""name: fake
models:
  - name: claude
    provider: anthropic
    apiKey: {f['anthropic_token']}
""")
    _json(root / ".trae-cn" / "installed-plugins.json", {"plugins": {"fake:demo": {"version": "1.0.0"}}})
    _json(root / ".trae-cn" / "mcps" / "demo.json",
          {"command": "node", "args": [f"{home}/.trae-cn/mcps/server.js"]})

    # ---- 共享目录 / 切换器 / dsh ---------------------------------------- #
    _write(root / ".agents" / "team.md", "# 团队规范\n")
    _write(root / ".agents" / "skills" / "demo" / "SKILL.md", "# Agents Demo\n")
    _json(root / ".agents" / "team-keys" / "key.json", {"key": f["github_token"]}, 0o600)
    _json(root / ".cc-switch" / "settings.json", {"showInTray": True, "enableLocalProxy": False})
    _json(root / ".cc-switch" / "live-state.json", {"current": {"apiKey": f["openai_key"]}}, 0o600)
    _write(root / ".dsh" / "AGENTS.md", "# dsh 规范\n")
    _write(root / ".dsh" / ".credentials.yaml",
           f"version: 1\nrefs:\n  DEEPSEEK_API_KEY: {f['openai_key']}\n", 0o600)

    # ---- Shell / SSH / launchd ------------------------------------------ #
    _write(root / ".zshrc", f"""# >>> conda initialize >>>
__conda_setup="$('/opt/homebrew/Caskroom/miniconda/base/bin/conda' 'shell.bash' 'hook' 2> /dev/null)"
# <<< conda initialize <<<

export ANTHROPIC_AUTH_TOKEN="{f['anthropic_token']}"
export ANTHROPIC_BASE_URL="https://api.example.com"
export HTTPS_PROXY="{f['proxy_url_creds']}"
alias ll='ls -la'
""")
    _write(root / ".ssh" / "config", """Host demo
  HostName 10.0.0.2
  User demo
  IdentityFile ~/.ssh/id_rsa

Host bastion
  HostName bastion.example.com
  ProxyJump demo
""")
    _write(root / ".ssh" / "id_rsa", f["private_key_block"] + "\n", 0o600)
    _write(root / "Library" / "LaunchAgents" / "com.fake.aip-proxy.plist", f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.fake.aip-proxy</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>launchctl setenv HTTP_PROXY '{f['proxy_url_creds']}'</string>
  </array>
</dict>
</plist>
""")

    # ---- 应用配置目录 --------------------------------------------------- #
    _json(root / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json", {
        "mcpServers": {"fs": {"command": f"{home}/.local/bin/mcp-fs",
                              "args": [f"{home}/Documents"],
                              "env": {"FS_TOKEN": f["github_token"]}}}
    })
    _write(root / "Library" / "Application Support" / "Cursor" / "User" / "settings.json",
           """{
  // 用户偏好：注释必须保留
  "editor.fontSize": 14,
  "mcp.servers": {
    "demo": {
      "command": "/opt/homebrew/bin/npx",
      "args": ["-y", "@fake/mcp"],
      "env": { "DEMO_TOKEN": "%s" }
    }
  },
}
""" % f["github_token"])
    _json(root / "Library" / "Application Support" / "Cursor" / "User" / "mcp.json", {
        "mcpServers": {"demo": {"command": "npx", "args": ["-y", "@fake/mcp"],
                                "env": {"DEMO_API_KEY": f["generic_api_key"]}}}
    })
    return dict(FAKE)


def main() -> int:
    ap = argparse.ArgumentParser(description="生成合成 AI 环境（fixture HOME）")
    ap.add_argument("--root", default="/tmp/aip-lab/home", help="目标目录（会被清空重建）")
    ap.add_argument("--manifest", default=None, help="把植入的假密钥清单写到该 JSON 文件")
    args = ap.parse_args()

    root = Path(args.root).expanduser()
    planted = build_fixture(root)
    files = sum(1 for p in root.rglob("*") if p.is_file())
    print(f"已生成 fixture HOME：{root}（{files} 个文件）")
    if args.manifest:
        Path(args.manifest).expanduser().write_text(
            json.dumps(planted, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"假密钥清单：{args.manifest}")
    print("注意：其中的密钥全部是格式真实、值无效的假值。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
