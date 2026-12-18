"""plan：纯只读计算导入计划（不创建、不修改任何文件）。

每个条目的处理顺序固定为：解析密钥占位符 → 反向展开与命令适配 → 与目标机文件合并。
"""
from __future__ import annotations

import difflib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ai_porter.core.bundle import Bundle, BundleError
from ai_porter.core.crypto import VaultError, decrypt_secrets
from ai_porter.core.jsonc import loads_jsonc
from ai_porter.core.merger import Conflict, default_markers, merge
from ai_porter.core.models import ManifestItem, PlanAction, PlanResult, SkippedRecord
from ai_porter.core.registry import Registry
from ai_porter.core.secrets import BUILTIN_PATTERNS, mask
from ai_porter.core.secrets_resolver import SecretResolver
from ai_porter.core.target import TargetContext, can_touch, resolve_target_path
from ai_porter.core.transforms import adapt_mcp, expand_doc, expand_text

STRUCTURED_FORMATS = ("json", "jsonc", "toml", "yaml", "ini")
STRONG_PATTERNS = [pat for _kind, pat, conf in BUILTIN_PATTERNS if conf == "high"]


class PlanError(Exception):
    """无法生成计划（口令错误、包不可用等）。"""


def _expand(values: list[str] | None) -> list[str]:
    if not values:
        return []
    return [part.strip() for value in values for part in value.split(",") if part.strip()]


def mask_secrets(text: str, values: list[str]) -> str:
    """diff 前打码：已知密钥值 + 强特征命中一律替换为掩码。"""
    out = text
    for value in sorted(values, key=len, reverse=True):
        if value and len(value) >= 6:
            out = out.replace(value, mask(value))
    for pat in STRONG_PATTERNS:
        out = pat.sub(lambda m: mask(m.group(0)), out)
    return out


def _diff(old: str, new: str, values: list[str]) -> str:
    old_m = mask_secrets(old, values).splitlines(keepends=True)
    new_m = mask_secrets(new, values).splitlines(keepends=True)
    return "".join(difflib.unified_diff(old_m, new_m, "目标机（现状）", "导入后", n=2))


def _compat_level(item: ManifestItem, platform: str) -> str:
    key = platform if platform in item.compat else ("wsl" if platform == "linux" else "mac")
    return item.compat.get(key, "manual")


def _plan_item(bundle: Bundle, registry: Registry, ctx: TargetContext, item: ManifestItem,
               resolver: SecretResolver, conflict: Conflict, with_diff: bool,
               plan: PlanResult) -> tuple[PlanAction, str | None]:
    """返回 (动作, 落盘内容)。落盘内容只给 importer 用，绝不进入 PlanResult。"""
    parts = item.id.split("/", 2)
    entry_id = parts[1] if len(parts) > 1 else ""
    action = PlanAction(item_id=item.id, adapter=item.adapter, entry=entry_id,
                        category=item.category, kind=item.kind, format=item.format,
                        merge=item.merge, action="MANUAL", source_path=item.source_path)

    def manual(reason: str, advice: str = "") -> tuple[PlanAction, None]:
        action.action = "MANUAL"
        action.reason = reason
        plan.manual_items.append(SkippedRecord(id=f"{item.adapter}/{entry_id}", reason=reason,
                                               advice=advice or item.compat.get("notes", "")))
        return action, None

    if item.kind == "command":
        return manual("runtime 清单，不落盘（见 restore_runtime 脚本）")

    level = _compat_level(item, ctx.platform)
    if level in ("manual", "none"):
        return manual(f"compat.{ctx.platform}={level}")
    if item.merge == "manual":
        return manual("merge=manual")

    adapter = registry.get(item.adapter)
    entry = next((e for e in adapter.entries if e.id == entry_id), None) if adapter else None
    if entry is None:
        return manual("目标机没有对应的 adapter/entry 定义")

    target, notes = resolve_target_path(item, entry, ctx)
    action.warnings.extend(notes)
    if target is None:
        return manual(notes[-1] if notes else "无法解析目标路径")
    action.target_path = target
    fs_path = Path(target) if can_touch(ctx) else None      # 跨平台 dry-run 不碰文件系统
    action.target_exists = bool(fs_path and fs_path.exists())

    try:
        payload = bundle.payload_text(item)
    except BundleError as exc:
        return manual(str(exc))

    # 1) 密钥占位符
    doc = None
    if item.format in ("json", "jsonc"):
        try:
            doc = loads_jsonc(payload)
        except json.JSONDecodeError as exc:
            return manual(f"bundle 内容不是合法 JSON：{exc}")
        resolution = resolver.resolve_doc(doc)
        bundle_text = ""
    else:
        bundle_text, resolution = resolver.resolve_text(payload)
    action.missing_secrets = list(resolution.unresolved)
    plan.unresolved_secrets.extend(n for n in resolution.unresolved
                                   if n not in plan.unresolved_secrets)
    if resolution.unresolved and item.format in STRUCTURED_FORMATS:
        return manual("结构化文件存在未解析的密钥占位符")

    # 2) 反向展开 + 命令适配
    if doc is not None:
        _count, issues = expand_doc(doc, ctx)
        adapt = adapt_mcp(doc, ctx, entry, item.category, item.format)
        action.conversions.extend(adapt.conversions)
        action.missing_commands.extend(adapt.missing_commands)
        action.warnings.extend(f"path-not-found: {p}" for p in issues)
        bundle_text = json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
    else:
        bundle_text, issues = expand_text(bundle_text, ctx)
        action.warnings.extend(f"path-not-found: {p}" for p in issues)
    for name in action.missing_commands:
        if name not in plan.missing_commands:
            plan.missing_commands.append(name)

    # 3) 与目标机现状合并
    target_text = None
    if action.target_exists and fs_path is not None:
        try:
            target_text = fs_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return manual(f"目标文件无法读取：{exc}")

    markers = tuple(entry.markers[:2]) if len(entry.markers) >= 2 else default_markers(
        item.adapter, entry_id)
    outcome = merge(item.merge, item.format, target_text, bundle_text, kind=item.kind,
                    markers=markers, adapter_id=item.adapter, entry_id=entry_id,
                    conflict=conflict)
    action.action = outcome.action
    if outcome.reason:
        action.reason = outcome.reason
    action.warnings.extend(outcome.warnings)
    action.warnings.extend(f"conflict: {c}" for c in outcome.conflicts)

    if with_diff and outcome.text is not None:
        action.diff = _diff(target_text or "", outcome.text, resolver.known_values())
    return action, outcome.text


@dataclass
class ComputedPlan:
    """plan 结果 + 每个条目的落盘内容（仅 importer 使用）。"""

    result: PlanResult
    texts: dict[str, str] = field(default_factory=dict)      # item_id → 落盘文本
    modes: dict[str, str] = field(default_factory=dict)      # item_id → manifest 里的权限位


def compute_plan(bundle: Bundle, registry: Registry, ctx: TargetContext, *,
                 categories: list[str] | None = None, adapters: list[str] | None = None,
                 password: str | None = None, env_file: Path | None = None,
                 on_missing: str = "warn", prompt_fn: Callable[[str], str | None] | None = None,
                 conflict: Conflict = "overwrite", with_diff: bool = False) -> ComputedPlan:
    """生成导入计划与落盘内容。全程只读：不创建备份目录、不写任何目标文件。"""
    manifest = bundle.manifest
    vault: dict[str, str] | None = None
    if manifest.mode == "vault":
        blob = bundle.vault_blob()
        if blob is None:
            raise PlanError("vault 模式但缺少 vault/secrets.enc")
        if not password:
            raise PlanError("vault 模式需要口令")
        try:
            vault = decrypt_secrets(blob, password)
        except (VaultError, ValueError, KeyError) as exc:
            raise PlanError(f"保险箱解密失败：{exc}") from exc

    resolver = SecretResolver(mode=manifest.mode, vault=vault, env_file=env_file,
                              on_missing=on_missing, prompt_fn=prompt_fn)
    cats, ids = _expand(categories), _expand(adapters)

    plan = PlanResult(bundle_id=manifest.bundle_id, mode=manifest.mode, source=manifest.source,
                      target_platform=ctx.platform, home=str(ctx.home))
    plan.runtime = list(manifest.runtime)
    plan.manual_items = list(manifest.skipped)
    plan.warnings.append("缺失命令检测基于当前主机 PATH；跨平台 dry-run 时仅作提示")

    computed = ComputedPlan(result=plan)
    seen_targets: dict[str, str] = {}      # 目标路径 → 首个处理的 item_id
    for item in manifest.items:
        if cats and item.category not in cats:
            continue
        if ids and item.adapter not in ids:
            continue
        action, text = _plan_item(bundle, registry, ctx, item, resolver, conflict,
                                  with_diff, plan)
        if action.target_path and action.target_path in seen_targets:
            # 多个条目落到同一路径（如 file 型与 dir 型条目重叠）：只保留先处理的那个
            action.action = "SKIP"
            action.reason = f"duplicate-target：已由 {seen_targets[action.target_path]} 处理"
            text = None
        elif action.target_path and action.action in ("CREATE", "MERGE", "REPLACE"):
            seen_targets[action.target_path] = item.id
        plan.actions.append(action)
        if text is not None:
            computed.texts[item.id] = text
            computed.modes[item.id] = item.mode
    return computed


def build_plan(bundle: Bundle, registry: Registry, ctx: TargetContext, **kwargs) -> PlanResult:
    """只读生成导入计划（不含落盘内容）。"""
    return compute_plan(bundle, registry, ctx, **kwargs).result
