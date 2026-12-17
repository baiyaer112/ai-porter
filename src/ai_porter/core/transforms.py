"""导入侧变换：占位符反向展开（JSON 的 key 与 value）、Windows MCP 命令适配、缺失工具检测。

处理顺序由 planner 保证：先解析密钥占位符 → 再做本模块的展开/适配 → 最后合并。
"""
from __future__ import annotations

import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ai_porter.core.jsonpath import select
from ai_porter.core.models import Entry, TransformRecord
from ai_porter.core.paths import RUNNERS
from ai_porter.core.target import TargetContext, expand, looks_like_path, to_platform_path

# Windows 下这些命令是 .cmd 批处理，客户端直接 spawn 会 ENOENT，需要包一层 cmd /c
BATCH_RUNNERS = {"npx", "npm", "pnpm", "yarn", "npx.cmd", "npm.cmd", "pnpm.cmd", "yarn.cmd"}
DEFAULT_SERVER_PATHS = ("$.mcpServers.*", "$.servers.*", "$.mcp.servers.*", "$.context_servers.*")
MAX_PATH_ISSUES = 50
_TOKEN_RE = re.compile(r"(?<![\w:/])(?:[A-Za-z]:[\\/]|~?/)[^\s\"'`,;()\[\]{}]+")
_SHELL_FLAGS = {"/c", "-c", "/k", "-k"}


@dataclass
class AdaptResult:
    conversions: list[TransformRecord] = field(default_factory=list)
    missing_commands: list[str] = field(default_factory=list)
    path_issues: list[str] = field(default_factory=list)


def _record(pointer: str, kind: str, old: str, new: str) -> TransformRecord:
    return TransformRecord(pointer=pointer, kind=kind, **{"from": old, "to": new})


def strip_runner_prefix(cmd: str) -> str:
    """${BREW_PREFIX}/bin/uvx、/opt/homebrew/bin/npx → 纯命令名（仅限已知 runner）。"""
    normalized = cmd.replace("\\", "/")
    if "/" not in normalized:
        return cmd
    base = normalized.rsplit("/", 1)[-1]
    if base in RUNNERS or base.lower() in BATCH_RUNNERS:
        return base
    return cmd


def _issue(path_value: str, issues: list[str]) -> None:
    if len(issues) >= MAX_PATH_ISSUES:
        return
    p = Path(path_value)
    if p.is_absolute() and not p.parent.exists() and path_value not in issues:
        issues.append(path_value)


# --------------------------------------------------------------------------- #
# 文档级反向展开
# --------------------------------------------------------------------------- #


def expand_doc(doc: Any, ctx: TargetContext) -> tuple[int, list[str]]:
    """递归展开 JSON 的 key 与 value，返回 (改写次数, path-not-found 列表)。

    key 与 value 都展开，避免「源机绝对路径 key」与「目标机绝对路径 key」并存成两条。
    """
    count = 0
    issues: list[str] = []

    def walk(node: Any) -> None:
        nonlocal count
        if isinstance(node, dict):
            for key in list(node.keys()):
                value = node[key]
                current_key = key
                if isinstance(key, str) and ("${" in key or looks_like_path(key)):
                    new_key = to_platform_path(expand(key, ctx), ctx)
                    if new_key != key:
                        node[new_key] = node.pop(key)
                        count += 1
                        current_key = new_key
                    _issue(new_key, issues)
                if isinstance(value, str) and ("${" in value or looks_like_path(value)):
                    new_value = to_platform_path(expand(value, ctx), ctx)
                    if new_value != value:
                        node[current_key] = new_value
                        count += 1
                    _issue(new_value, issues)
                elif isinstance(value, (dict, list)):
                    walk(value)
        elif isinstance(node, list):
            for idx, value in enumerate(node):
                if isinstance(value, str) and ("${" in value or looks_like_path(value)):
                    new_value = to_platform_path(expand(value, ctx), ctx)
                    if new_value != value:
                        node[idx] = new_value
                        count += 1
                    _issue(new_value, issues)
                elif isinstance(value, (dict, list)):
                    walk(value)

    walk(doc)
    return count, issues


def _convert_paths_in_text(text: str, ctx: TargetContext) -> str:
    def repl(match: re.Match[str]) -> str:
        token = match.group(0)
        return token.replace("/", "\\") if looks_like_path(token) else token

    return _TOKEN_RE.sub(repl, text)


def expand_text(text: str, ctx: TargetContext) -> tuple[str, list[str]]:
    """整段文本反向展开（shell_block、TOML/YAML 等），并收集 path-not-found。"""
    out = expand(text, ctx)
    if ctx.sep != "/":
        out = _convert_paths_in_text(out, ctx)
    issues: list[str] = []
    for match in _TOKEN_RE.finditer(out):
        _issue(match.group(0).rstrip(".,;:"), issues)
    return out, issues


# --------------------------------------------------------------------------- #
# Windows MCP 命令适配（父节点级）
# --------------------------------------------------------------------------- #


def adapt_server(server: dict, ctx: TargetContext,
                 pointer: str) -> tuple[list[TransformRecord], list[str]]:
    """对一个 MCP server 对象做跨字段适配；已是 cmd /c 时保持幂等。"""
    conversions: list[TransformRecord] = []
    missing: list[str] = []
    cmd = server.get("command")
    args = server.get("args") if isinstance(server.get("args"), list) else None

    if isinstance(cmd, str) and cmd:
        new_cmd = strip_runner_prefix(cmd)
        if new_cmd != cmd:
            conversions.append(_record(f"{pointer}.command", "executable", cmd, new_cmd))
            server["command"] = new_cmd
            cmd = new_cmd
        if ctx.platform == "windows":
            base = cmd.replace("\\", "/").rsplit("/", 1)[-1].lower()
            already = base == "cmd" and bool(args) and str(args[0]).lower() in ("/c", "-c")
            if base in BATCH_RUNNERS and not already:
                new_args = ["/c", cmd, *(args or [])]
                conversions.append(_record(f"{pointer}.command", "mcp_command_spec",
                                           cmd, f"cmd /c {cmd}"))
                server["command"] = "cmd"
                server["args"] = new_args
                args = new_args
        final = server.get("command")
        if isinstance(final, str) and final and final.lower() != "cmd" \
                and shutil.which(final) is None:
            missing.append(final)

    if args:
        for idx, arg in enumerate(args):
            if isinstance(arg, str) and arg.lower() not in _SHELL_FLAGS and looks_like_path(arg):
                new_arg = to_platform_path(expand(arg, ctx), ctx)
                if new_arg != arg:
                    conversions.append(_record(f"{pointer}.args[{idx}]", "path", arg, new_arg))
                    args[idx] = new_arg
    return conversions, missing


def adapt_mcp(doc: Any, ctx: TargetContext, entry: Entry,
              category: str, fmt: str) -> AdaptResult:
    """按显式规则或内置默认（Windows + mcp 类 JSON/JSONC）适配所有 server 对象。"""
    result = AdaptResult()
    rules = [r for r in entry.transforms if r.kind == "mcp_command_spec"]
    if rules:
        paths = [r.path for r in rules]
    elif ctx.platform == "windows" and category == "mcp" and fmt in ("json", "jsonc"):
        paths = list(DEFAULT_SERVER_PATHS)
    else:
        return result

    seen: set[int] = set()
    for path in paths:
        for node in select(doc, path):
            if not isinstance(node.value, dict) or id(node.value) in seen:
                continue
            seen.add(id(node.value))
            conversions, missing = adapt_server(node.value, ctx, node.pointer)
            result.conversions.extend(conversions)
            result.missing_commands.extend(missing)
    return result
