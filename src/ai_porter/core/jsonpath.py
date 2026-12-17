"""JSONPath 子集：$ / .key / .* / [n] / [*] / ["含点键名"] / ..key。

select() 返回的节点携带 parent 与 key，便于原地读取或替换值。
指针字符串仅用于展示与 manifest 记录；键名本身含 . 或 [ 时请用 ["key"] 语法。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

Token = tuple[str, str]


class JSONPathError(ValueError):
    pass


@dataclass
class Node:
    parent: Any
    key: Any
    value: Any
    pointer: str


def parse(expr: str) -> list[Token]:
    if not expr.startswith("$"):
        raise JSONPathError(f"JSONPath 必须以 $ 开头: {expr!r}")
    tokens: list[Token] = [("root", "")]
    i = 1
    while i < len(expr):
        if expr.startswith("..", i):
            i += 2
            if i < len(expr) and expr[i] == "*":
                tokens.append(("descend_all", ""))
                i += 1
                continue
            j = i
            while j < len(expr) and (expr[j].isalnum() or expr[j] in "_-"):
                j += 1
            if j == i:
                raise JSONPathError(f".. 之后需要键名或 *: {expr!r}")
            tokens.append(("descend", expr[i:j]))
            i = j
        elif expr[i] == ".":
            i += 1
            if i < len(expr) and expr[i] == "*":
                tokens.append(("wildcard", ""))
                i += 1
                continue
            j = i
            while j < len(expr) and (expr[j].isalnum() or expr[j] in "_-"):
                j += 1
            if j == i:
                raise JSONPathError(f". 之后需要键名: {expr!r}")
            tokens.append(("key", expr[i:j]))
            i = j
        elif expr[i] == "[":
            j = expr.find("]", i)
            if j < 0:
                raise JSONPathError(f"缺少 ]: {expr!r}")
            inner = expr[i + 1:j]
            if inner == "*":
                tokens.append(("wildcard", ""))
            elif inner.isdigit():
                tokens.append(("index", inner))
            else:
                tokens.append(("key", inner.strip("'\"")))
            i = j + 1
        else:
            raise JSONPathError(f"不支持的片段: {expr[i:]!r}")
    return tokens


def _children(container: Any, pointer: str) -> list[Node]:
    out: list[Node] = []
    if isinstance(container, dict):
        for k, v in container.items():
            out.append(Node(container, k, v, f"{pointer}.{k}"))
    elif isinstance(container, list):
        for idx, v in enumerate(container):
            out.append(Node(container, idx, v, f"{pointer}[{idx}]"))
    return out


def _descend(container: Any, pointer: str, name: str, acc: list[Node]) -> None:
    if isinstance(container, dict):
        for k, v in container.items():
            p = f"{pointer}.{k}"
            if k == name:
                acc.append(Node(container, k, v, p))
            _descend(v, p, name, acc)
    elif isinstance(container, list):
        for idx, v in enumerate(container):
            _descend(v, f"{pointer}[{idx}]", name, acc)


def _descend_all(container: Any, pointer: str, acc: list[Node]) -> None:
    for node in _children(container, pointer):
        acc.append(node)
        _descend_all(node.value, node.pointer, acc)


def select(doc: Any, expr: str) -> list[Node]:
    """返回匹配节点；节点自带 parent/key，可直接 node.parent[node.key] = new_value。"""
    tokens = parse(expr)
    nodes: list[Node] = [Node(None, None, doc, "$")]
    for op, arg in tokens[1:]:
        nxt: list[Node] = []
        for n in nodes:
            container = n.value
            if op == "key":
                if isinstance(container, dict) and arg in container:
                    nxt.append(Node(container, arg, container[arg], f"{n.pointer}.{arg}"))
            elif op == "index":
                if isinstance(container, list) and int(arg) < len(container):
                    idx = int(arg)
                    nxt.append(Node(container, idx, container[idx], f"{n.pointer}[{idx}]"))
            elif op == "wildcard":
                nxt.extend(_children(container, n.pointer))
            elif op == "descend":
                found: list[Node] = []
                _descend(container, n.pointer, arg, found)
                nxt.extend(found)
            elif op == "descend_all":
                found_all: list[Node] = []
                _descend_all(container, n.pointer, found_all)
                nxt.extend(found_all)
        nodes = nxt
    return nodes
