"""导入侧密钥解析：vault 回填 / redact 四级优先级。

优先级：vault 密文 → 进程环境变量 → --env-file → 交互提示（仅 prompt 模式）。
本模块只对外暴露「变量名」，解析出的明文绝不进入任何报告或日志。
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

PLACEHOLDER_RE = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}")


@dataclass
class Resolution:
    resolved: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)

    def merge(self, other: "Resolution") -> None:
        for name in other.resolved:
            if name not in self.resolved:
                self.resolved.append(name)
        for name in other.unresolved:
            if name not in self.unresolved:
                self.unresolved.append(name)


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().removeprefix("export ").strip()
        value = value.strip().strip("'\"")
        if key:
            values[key] = value
    return values


class SecretResolver:
    def __init__(self, *, mode: str, vault: dict[str, str] | None = None,
                 env_file: Path | None = None, on_missing: str = "warn",
                 prompt_fn: Callable[[str], str | None] | None = None) -> None:
        self.mode = mode
        self.on_missing = on_missing
        self._prompt = prompt_fn
        self._values: dict[str, str] = {}
        self._env_file: dict[str, str] = parse_env_file(env_file) if env_file else {}
        self._asked: set[str] = set()

        for placeholder, value in (vault or {}).items():
            match = PLACEHOLDER_RE.fullmatch(placeholder)
            self._values[match.group(1) if match else placeholder] = value

    # -- 查找 ------------------------------------------------------------- #
    def lookup(self, name: str) -> str | None:
        if name in self._values:
            return self._values[name]
        if name in os.environ:
            return os.environ[name]
        if name in self._env_file:
            return self._env_file[name]
        if self.on_missing == "prompt" and self._prompt and name not in self._asked:
            self._asked.add(name)
            value = self._prompt(name)
            if value:
                self._values[name] = value
                return value
        return None

    def names(self, text: str) -> list[str]:
        return sorted({m.group(1) for m in PLACEHOLDER_RE.finditer(text)})

    def known_values(self) -> list[str]:
        return list(self._values.values())

    # -- 解析 ------------------------------------------------------------- #
    def resolve_text(self, text: str) -> tuple[str, Resolution]:
        result = Resolution()

        def repl(match: re.Match[str]) -> str:
            name = match.group(1)
            value = self.lookup(name)
            if value is None:
                if name not in result.unresolved:
                    result.unresolved.append(name)
                return match.group(0)
            if name not in result.resolved:
                result.resolved.append(name)
            return value

        return PLACEHOLDER_RE.sub(repl, text), result

    def resolve_doc(self, doc: Any) -> Resolution:
        result = Resolution()

        def walk(node: Any) -> None:
            if isinstance(node, dict):
                for key, value in node.items():
                    if isinstance(value, str) and "{{" in value:
                        node[key], res = self.resolve_text(value)
                        result.merge(res)
                    elif isinstance(value, (dict, list)):
                        walk(value)
            elif isinstance(node, list):
                for idx, value in enumerate(node):
                    if isinstance(value, str) and "{{" in value:
                        node[idx], res = self.resolve_text(value)
                        result.merge(res)
                    elif isinstance(value, (dict, list)):
                        walk(value)

        walk(doc)
        return result
