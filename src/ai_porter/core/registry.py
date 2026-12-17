"""Adapter 注册表：加载内置与用户 YAML，pydantic 校验，同 id 用户覆盖内置。"""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from ai_porter.core.models import Adapter

BUILTIN_DIR = Path(__file__).resolve().parent.parent / "adapters"
USER_DIR = Path.home() / ".ai-porter" / "adapters"


class Registry:
    def __init__(self, adapters: list[Adapter], errors: list[str]) -> None:
        self.adapters = adapters
        self.errors = errors

    @classmethod
    def load(cls, user_dir: Path | None = None) -> "Registry":
        errors: list[str] = []
        by_id: dict[str, Adapter] = {}
        for base in (BUILTIN_DIR, user_dir or USER_DIR):
            if not base.is_dir():
                continue
            for path in sorted(base.rglob("*.y*ml")):
                try:
                    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                    adapter = Adapter.model_validate(raw)
                except (ValidationError, yaml.YAMLError, OSError) as exc:
                    errors.append(f"{path}: {exc}")
                    continue
                by_id[adapter.id] = adapter   # 后加载（用户目录）覆盖内置
        adapters = sorted(by_id.values(), key=lambda a: (a.category, a.priority, a.id))
        return cls(adapters, errors)

    def enabled(self) -> list[Adapter]:
        return [a for a in self.adapters if a.enabled]

    def get(self, adapter_id: str) -> Adapter | None:
        return next((a for a in self.adapters if a.id == adapter_id), None)

    def select(self, categories: list[str] | None, ids: list[str] | None) -> list[Adapter]:
        out = self.enabled()
        if categories:
            out = [a for a in out if a.category in categories]
        if ids:
            out = [a for a in out if a.id in ids]
        return out
