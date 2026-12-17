"""多策略合并引擎：deep / keys / replace / skip-if-exists / block / manual。

约定：
  * deep：对象递归合并，同名叶子键 bundle 覆盖（可用 conflict=keep-target 反转）；
    数组保序去重，对象数组按 name/id 键合并；目标机独有键一律保留。
  * keys：只处理 bundle 中存在的顶层键（存在则递归合并），目标机其他顶层键不动。
  * JSON/JSONC 走结构化合并；JSONC 优先做保留注释的局部补丁，失败才整体重写并告警。
  * TOML/YAML/ini/文本走顶层块级合并：keys 只补缺失块，deep 额外替换同名块。
  * block：shell_block 用起止锚点做幂等替换/追加；其余（如 ssh config）按 Host 块合并。
  * 任何策略都不会删除目标机独有的内容。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from ai_porter.core.jsonc import loads_jsonc
from ai_porter.core.jsonc_spans import scan_root_object
from ai_porter.core.models import ActionKind, MergeMode

Conflict = Literal["overwrite", "keep-target"]

_TOP_KEY_RE = {
    "toml": re.compile(r"^(?P<key>[A-Za-z0-9_.\-\"']+)\s*="),
    "yaml": re.compile(r"^(?P<key>[A-Za-z0-9_.\-]+)\s*:"),
    "ini": re.compile(r"^\[(?P<key>[^\]]+)\]"),
}
_DEFAULT_KEY_RE = re.compile(r"^(?P<key>[A-Za-z0-9_.\-]+)\s*[:=]")
_HOST_RE = re.compile(r"^\s*(Host|Match|Include)\s+(?P<pattern>.+?)\s*$", re.IGNORECASE)


@dataclass
class MergeOutcome:
    action: ActionKind
    text: str | None = None
    warnings: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)
    reason: str = ""


# --------------------------------------------------------------------------- #
# 结构化合并
# --------------------------------------------------------------------------- #


def _scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def _identity_key(items: list[Any]) -> str | None:
    for candidate in ("name", "id"):
        if all(isinstance(x, dict) and candidate in x for x in items if isinstance(x, dict)) \
                and any(isinstance(x, dict) for x in items):
            return candidate
    return None


def _merge_lists(target: list, source: list, conflict: Conflict, path: str,
                 conflicts: list[str]) -> list:
    if all(_scalar(x) for x in target + source):
        out = list(target)
        for item in source:
            if item not in out:
                out.append(item)
        return out
    key = _identity_key(target + source)
    if key is None:
        out = list(target)
        for item in source:
            if item not in out:
                out.append(item)
        return out
    out = [dict(x) if isinstance(x, dict) else x for x in target]
    positions = {x[key]: i for i, x in enumerate(out) if isinstance(x, dict) and key in x}
    for item in source:
        if isinstance(item, dict) and key in item and item[key] in positions:
            idx = positions[item[key]]
            out[idx] = deep_merge(out[idx], item, conflict, f"{path}[{key}={item[key]}]", conflicts)
        elif item not in out:
            out.append(item)
            if isinstance(item, dict) and key in item:
                positions[item[key]] = len(out) - 1
    return out


def deep_merge(target: Any, source: Any, conflict: Conflict = "overwrite",
               path: str = "$", conflicts: list[str] | None = None) -> Any:
    conflicts = conflicts if conflicts is not None else []
    if isinstance(source, dict) and isinstance(target, dict):
        out = dict(target)
        for key, value in source.items():
            out[key] = deep_merge(out[key], value, conflict, f"{path}.{key}", conflicts) \
                if key in out else value
        return out
    if isinstance(source, list) and isinstance(target, list):
        return _merge_lists(target, source, conflict, path, conflicts)
    if source == target:
        return target
    conflicts.append(path)
    return target if conflict == "keep-target" else source


def keys_merge(target: dict, source: dict, conflict: Conflict = "overwrite",
               conflicts: list[str] | None = None) -> dict:
    """只处理 bundle 中存在的顶层键；目标机其他顶层键原样保留。"""
    conflicts = conflicts if conflicts is not None else []
    out = dict(target)
    for key, value in source.items():
        out[key] = deep_merge(out[key], value, conflict, f"$.{key}", conflicts) if key in out else value
    return out


def _render_value(value: Any, indent: str) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2).replace("\n", "\n" + indent)


def patch_jsonc(target_text: str, target_doc: dict,
                merged: dict) -> tuple[str | None, list[str]]:
    """在原文上只替换/插入变化的顶层成员，注释、缩进、尾逗号原样保留。

    失败时返回 (None, 原因列表)，由调用方回退到整体重写。
    """
    spans = scan_root_object(target_text)
    if spans is None:
        return None, ["无法定位顶层成员"]
    if spans.duplicates:
        return None, ["目标文件存在重复键"]
    by_key = {m.key: m for m in spans.members}

    edits: list[tuple[int, int, str]] = []
    inserts: list[tuple[str, Any]] = []
    for key, new_value in merged.items():
        if key in by_key:
            if target_doc.get(key) == new_value:
                continue
            span = by_key[key]
            if span.has_comment:
                return None, [f"成员 {key} 内部含注释"]
            edits.append((span.value_start, span.value_end, _render_value(new_value, spans.indent)))
        else:
            inserts.append((key, new_value))
    if not edits and not inserts:
        return None, []

    out = target_text
    if inserts:
        rendered = [f'{spans.indent}{json.dumps(k, ensure_ascii=False)}: {_render_value(v, spans.indent)}'
                    for k, v in inserts]
        if spans.members:
            pos = spans.members[-1].value_end
            chunk = ",\n" + ",\n".join(rendered)
        else:
            pos = spans.close_pos
            chunk = "\n" + ",\n".join(rendered) + "\n"
        out = out[:pos] + chunk + out[pos:]
    for start, end, replacement in sorted(edits, key=lambda e: -e[0]):
        out = out[:start] + replacement + out[end:]
    return out, []


def merge_json(mode: MergeMode, fmt: str, target_text: str | None,
               bundle_text: str, conflict: Conflict = "overwrite") -> MergeOutcome:
    if target_text is None:
        return MergeOutcome("CREATE", bundle_text)
    try:
        target_doc = loads_jsonc(target_text)
    except json.JSONDecodeError as exc:
        return MergeOutcome("MANUAL", None, warnings=[f"目标文件不是合法 JSON/JSONC：{exc}"],
                            reason="target-unparsable")
    try:
        source_doc = loads_jsonc(bundle_text)
    except json.JSONDecodeError as exc:
        return MergeOutcome("MANUAL", None, warnings=[f"bundle 内容不是合法 JSON：{exc}"],
                            reason="bundle-unparsable")
    if not isinstance(target_doc, dict) or not isinstance(source_doc, dict):
        return MergeOutcome("MANUAL", None, reason="非对象根节点，需人工处理")

    conflicts: list[str] = []
    merged = deep_merge(target_doc, source_doc, conflict, conflicts=conflicts) if mode == "deep" \
        else keys_merge(target_doc, source_doc, conflict, conflicts)
    if merged == target_doc:
        return MergeOutcome("SKIP", None, reason="no-change", conflicts=conflicts)

    if fmt == "jsonc":
        patched, reasons = patch_jsonc(target_text, target_doc, merged)
        if patched is not None:
            return MergeOutcome("MERGE", patched, conflicts=conflicts)
        return MergeOutcome("MERGE", json.dumps(merged, ensure_ascii=False, indent=2) + "\n",
                            warnings=reasons + ["comments-may-reformat"], conflicts=conflicts)
    return MergeOutcome("MERGE", json.dumps(merged, ensure_ascii=False, indent=2) + "\n",
                        warnings=["reformatted"], conflicts=conflicts)


# --------------------------------------------------------------------------- #
# 文本块级合并（TOML / YAML / ini / 纯文本）
# --------------------------------------------------------------------------- #


def _blocks(text: str, pattern: re.Pattern[str]) -> list[tuple[str, int, int]]:
    lines = text.splitlines()
    starts = [(i, m.group("key")) for i, line in enumerate(lines) if (m := pattern.match(line))]
    out: list[tuple[str, int, int]] = []
    for idx, (line_no, key) in enumerate(starts):
        end = starts[idx + 1][0] if idx + 1 < len(starts) else len(lines)
        out.append((key, line_no, end))
    return out


def merge_text(mode: MergeMode, fmt: str, target_text: str | None,
               bundle_text: str) -> MergeOutcome:
    if target_text is None:
        return MergeOutcome("CREATE", bundle_text)
    pattern = _TOP_KEY_RE.get(fmt, _DEFAULT_KEY_RE)
    target_blocks = _blocks(target_text, pattern)
    bundle_blocks = _blocks(bundle_text, pattern)
    if not bundle_blocks:
        return MergeOutcome("MANUAL", None, reason="bundle 中没有可识别的顶层键")

    bundle_lines = bundle_text.splitlines()
    target_map = {key: (start, end) for key, start, end in target_blocks}
    out_lines = target_text.splitlines()
    edits: list[tuple[int, int, list[str]]] = []
    appended: list[str] = []
    for key, start, end in bundle_blocks:
        lines = bundle_lines[start:end]
        if key in target_map:
            if mode == "deep":
                t_start, t_end = target_map[key]
                edits.append((t_start, t_end, lines))
        else:
            appended.extend(lines)
    for t_start, t_end, lines in sorted(edits, key=lambda e: -e[0]):
        out_lines[t_start:t_end] = lines
    if appended:
        if out_lines and out_lines[-1].strip():
            out_lines.append("")
        out_lines.extend(appended)

    new_text = "\n".join(out_lines) + "\n"
    if new_text == target_text:
        return MergeOutcome("SKIP", None, reason="no-change")
    return MergeOutcome("MERGE", new_text)


# --------------------------------------------------------------------------- #
# block：shell 锚点块 / SSH Host 块
# --------------------------------------------------------------------------- #


def merge_block(target_text: str | None, block_text: str,
                markers: tuple[str, str]) -> MergeOutcome:
    start_m, end_m = markers
    inner = [line for line in block_text.splitlines() if line.strip() not in (start_m, end_m)]
    if target_text is None:
        return MergeOutcome("CREATE", "\n".join([start_m, *inner, end_m]) + "\n")

    lines = target_text.splitlines()
    start = next((i for i, line in enumerate(lines) if line.strip() == start_m), -1)
    end = -1
    if start >= 0:
        end = next((i for i in range(start + 1, len(lines)) if lines[i].strip() == end_m), -1)
        if end < 0:
            return MergeOutcome("MANUAL", None, reason="标记块缺少结束锚点")
        new_lines = lines[:start + 1] + inner + lines[end:]
    else:
        new_lines = list(lines)
        if new_lines and new_lines[-1].strip():
            new_lines.append("")
        new_lines.extend([start_m, *inner, end_m])

    new_text = "\n".join(new_lines) + "\n"
    if new_text == target_text:
        return MergeOutcome("SKIP", None, reason="block-unchanged")
    return MergeOutcome("MERGE", new_text)


def _ssh_blocks(text: str) -> list[tuple[str, int, int]]:
    lines = text.splitlines()
    starts = [(i, m.group("pattern")) for i, line in enumerate(lines) if (m := _HOST_RE.match(line))]
    out: list[tuple[str, int, int]] = []
    for idx, (line_no, pattern) in enumerate(starts):
        end = starts[idx + 1][0] if idx + 1 < len(starts) else len(lines)
        out.append((pattern, line_no, end))
    return out


def merge_ssh_blocks(target_text: str | None, bundle_text: str) -> MergeOutcome:
    if target_text is None:
        return MergeOutcome("CREATE", bundle_text)
    existing = {pattern for pattern, _, _ in _ssh_blocks(target_text)}
    bundle_lines = bundle_text.splitlines()
    appended: list[str] = []
    conflicts: list[str] = []
    for pattern, start, end in _ssh_blocks(bundle_text):
        if pattern in existing:
            conflicts.append(f"Host {pattern} 已存在，保留目标机配置")
            continue
        appended.extend(bundle_lines[start:end] + [""])
    if not appended:
        return MergeOutcome("SKIP", None, reason="no-change", conflicts=conflicts)
    new_text = target_text.rstrip("\n") + "\n\n" + "\n".join(appended).rstrip("\n") + "\n"
    return MergeOutcome("MERGE", new_text, conflicts=conflicts)


# --------------------------------------------------------------------------- #
# 统一入口
# --------------------------------------------------------------------------- #


def default_markers(adapter_id: str, entry_id: str) -> tuple[str, str]:
    return (f"# >>> ai-porter:{adapter_id}:{entry_id} >>>",
            f"# <<< ai-porter:{adapter_id}:{entry_id} <<<")


def merge(mode: MergeMode, fmt: str, target_text: str | None, bundle_text: str, *,
          kind: str | None = None, markers: tuple[str, str] | None = None,
          adapter_id: str = "", entry_id: str = "",
          conflict: Conflict = "overwrite") -> MergeOutcome:
    if mode == "manual":
        return MergeOutcome("MANUAL", None, reason="merge=manual")
    if mode == "skip-if-exists":
        if target_text is not None:
            return MergeOutcome("SKIP", None, reason="exists")
        return MergeOutcome("CREATE", bundle_text)
    if mode == "replace":
        return MergeOutcome("CREATE", bundle_text) if target_text is None \
            else MergeOutcome("REPLACE", bundle_text)
    if mode == "block":
        if kind == "shell_block":
            return merge_block(target_text, bundle_text,
                               markers or default_markers(adapter_id, entry_id))
        return merge_ssh_blocks(target_text, bundle_text)
    if fmt in ("json", "jsonc"):
        return merge_json(mode, fmt, target_text, bundle_text, conflict)
    return merge_text(mode, fmt, target_text, bundle_text)
