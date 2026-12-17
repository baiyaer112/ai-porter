"""带偏移量的 JSONC 扫描：定位根对象的顶层成员，支撑保留注释的局部补丁。

零依赖；只处理「根是对象」的情况，其余一律返回 None（由调用方回退到整体重写）。
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field


@dataclass
class MemberSpan:
    key: str
    key_start: int
    value_start: int
    value_end: int
    has_comment: bool = False


@dataclass
class ObjectSpans:
    members: list[MemberSpan] = field(default_factory=list)
    open_pos: int = -1
    close_pos: int = -1
    indent: str = "  "
    duplicates: bool = False


def _skip_ws(text: str, i: int) -> int:
    n = len(text)
    while i < n:
        c = text[i]
        if c in " \t\r\n":
            i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            break
    return i


def _scan_string(text: str, i: int) -> int:
    """text[i] 必须是 '"'；返回闭合引号之后的下标，失败返回 -1。"""
    n = len(text)
    i += 1
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            return i + 1
        i += 1
    return -1


def _scan_value(text: str, i: int) -> tuple[int, bool]:
    """返回 (值结束下标, 区间内是否含注释)。"""
    n = len(text)
    if i >= n:
        return -1, False
    c = text[i]
    if c == '"':
        end = _scan_string(text, i)
        return end, False
    if c in "{[":
        depth = 0
        has_comment = False
        while i < n:
            ch = text[i]
            if ch == '"':
                end = _scan_string(text, i)
                if end < 0:
                    return -1, False
                i = end
                continue
            if ch == "/" and i + 1 < n and text[i + 1] in "/*":
                has_comment = True
                i = _skip_ws(text, i)
                continue
            if ch in "{[":
                depth += 1
            elif ch in "}]":
                depth -= 1
                if depth == 0:
                    return i + 1, has_comment
            i += 1
        return -1, False
    j = i
    while j < n and text[j] not in ",}] \t\r\n":
        j += 1
    return (j if j > i else -1), False


def _indent_of(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    prefix = text[start:pos]
    return prefix if prefix.strip() == "" else "  "


def scan_root_object(text: str) -> ObjectSpans | None:
    """扫描根对象的顶层成员；非对象根、语法异常一律返回 None。"""
    n = len(text)
    i = _skip_ws(text, 0)
    if i >= n or text[i] != "{":
        return None
    spans = ObjectSpans(open_pos=i)
    i += 1
    while True:
        i = _skip_ws(text, i)
        if i >= n:
            return None
        if text[i] == "}":
            spans.close_pos = i
            break
        if text[i] != '"':
            return None
        key_start = i
        key_end = _scan_string(text, i)
        if key_end < 0:
            return None
        try:
            key = json.loads(text[key_start:key_end])
        except json.JSONDecodeError:
            return None
        i = _skip_ws(text, key_end)
        if i >= n or text[i] != ":":
            return None
        value_start = _skip_ws(text, i + 1)
        value_end, has_comment = _scan_value(text, value_start)
        if value_end < 0:
            return None
        spans.members.append(MemberSpan(key, key_start, value_start, value_end, has_comment))
        if len(spans.members) == 1:
            spans.indent = _indent_of(text, key_start)
        i = value_end
        j = _skip_ws(text, i)
        if j < n and text[j] == ",":
            i = j + 1
        elif j < n and text[j] == "}":
            spans.close_pos = j
            break
        elif j >= n:
            return None

    keys = [m.key for m in spans.members]
    spans.duplicates = len(keys) != len(set(keys))
    return spans
