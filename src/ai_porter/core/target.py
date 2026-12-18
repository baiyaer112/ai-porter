"""目标机平台探测与路径展开（导入侧）。

与 paths.py 的导出侧标准化互为逆操作：这里把占位符展开成**目标平台**的真实路径，
并决定每个 manifest 条目落到目标机的哪个位置。
"""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from ai_porter.core.models import Entry, ManifestItem
from ai_porter.core.paths import PLACEHOLDERS, glob_root

TARGETS = ("mac", "windows", "wsl", "linux")
_WSL_RE = re.compile(r"(?i)microsoft|wsl")
_HASH_SUFFIX = re.compile(r"\.[0-9a-f]{6}$")
_PATH_START = re.compile(r"^(?:[A-Za-z]:[\\/]|/|~[\\/]|\$\{[A-Z_]+\})")
_RATIO_RE = re.compile(r"^[\d.]+/[\d.]+$")


def detect_target(option: str = "auto") -> str:
    """--platform auto|mac|windows|wsl；非 WSL 的 Linux 归为 linux。"""
    if option and option != "auto":
        if option not in TARGETS:
            raise ValueError(f"未知目标平台：{option}（可选 {'/'.join(TARGETS)}）")
        return option
    if sys.platform == "darwin":
        return "mac"
    if sys.platform == "win32":
        return "windows"
    if os.environ.get("WSL_DISTRO_NAME"):
        return "wsl"
    try:
        if _WSL_RE.search(Path("/proc/version").read_text(errors="replace")):
            return "wsl"
    except OSError:
        pass
    return "linux"


@dataclass
class TargetContext:
    platform: str
    home: Path
    user: str
    sep: str
    values: dict[str, str] = field(default_factory=dict)
    sandbox: bool = False

    def value(self, placeholder: str) -> str | None:
        return self.values.get(placeholder)


def _detect_brew() -> str | None:
    for cand in ("/opt/homebrew", "/usr/local"):
        if Path(cand, "bin", "brew").exists():
            return cand
    return None


def build_target(platform: str, home: Path | str | None = None) -> TargetContext:
    """构建目标机上下文；显式 home 或 AI_PORTER_HOME 一律视为沙箱，派生目录全部基于该 home。"""
    explicit = home is not None or bool(os.environ.get("AI_PORTER_HOME"))
    if home is None:
        home = os.environ.get("AI_PORTER_HOME") or None
    home_path = Path(home).expanduser() if home else Path.home()
    user = os.environ.get("USER") or os.environ.get("USERNAME") or home_path.name
    ctx = TargetContext(platform=platform, home=home_path, user=user,
                        sep="\\" if platform == "windows" else "/", sandbox=explicit)

    values: dict[str, str] = {"${HOME}": str(home_path)}
    if platform == "mac":
        values["${APP_SUPPORT}"] = str(home_path / "Library" / "Application Support")
        values["${XDG_CONFIG_HOME}"] = str(home_path / ".config")
        values["${LOCALAPPDATA}"] = str(home_path / "Library" / "Caches")
        values["${PROGRAMDATA}"] = "/Library/Application Support"
        brew = _detect_brew()
        if brew:
            values["${BREW_PREFIX}"] = brew
    elif platform == "windows":
        if explicit:
            appdata = home_path / "AppData" / "Roaming"
            local = home_path / "AppData" / "Local"
            program = home_path / "ProgramData"
        else:
            appdata = Path(os.environ.get("APPDATA", home_path / "AppData" / "Roaming"))
            local = Path(os.environ.get("LOCALAPPDATA", home_path / "AppData" / "Local"))
            program = Path(os.environ.get("PROGRAMDATA", "C:/ProgramData"))
        values["${APPDATA}"] = str(appdata)
        values["${LOCALAPPDATA}"] = str(local)
        values["${PROGRAMDATA}"] = str(program)
        values["${APP_SUPPORT}"] = str(appdata)      # mac 的 Application Support → %APPDATA%
        values["${XDG_CONFIG_HOME}"] = str(appdata)
    else:  # wsl / linux
        values["${XDG_CONFIG_HOME}"] = str(home_path / ".config")
        win_home = Path("/mnt/c/Users") / user
        if platform == "wsl" and win_home.exists():
            values["${APPDATA}"] = str(win_home / "AppData" / "Roaming")
            values["${LOCALAPPDATA}"] = str(win_home / "AppData" / "Local")
            values["${PROGRAMDATA}"] = "/mnt/c/ProgramData"
        # ${APP_SUPPORT} 刻意不提供：WSL/Linux 无对应目录，命中即判为不适用
    ctx.values = values
    return ctx


# --------------------------------------------------------------------------- #
# 展开与分隔符
# --------------------------------------------------------------------------- #


def expand(text: str, ctx: TargetContext) -> str:
    """占位符 → 目标平台路径；目标平台不提供的占位符原样保留（由调用方判定为不适用）。"""
    out = text
    for placeholder, real in ctx.values.items():
        out = out.replace(placeholder, real)
    return out


def looks_like_path(value: str) -> bool:
    if not value or "://" in value or _RATIO_RE.match(value):
        return False
    if _PATH_START.match(value):
        return True
    return "/" in value and not value.startswith("-") and not any(c.isspace() for c in value)


def to_platform_path(value: str, ctx: TargetContext) -> str:
    """路径型字符串按目标平台转换分隔符；非路径型（URL、参数）原样返回。"""
    if ctx.sep == "/" or not looks_like_path(value):
        return value
    return value.replace("/", "\\")


# --------------------------------------------------------------------------- #
# 目标模板选择与路径映射
# --------------------------------------------------------------------------- #


def _unix_like(template: str) -> bool:
    if "${APP_SUPPORT}" in template or "Library" in template:
        return False
    return template.startswith("${HOME}") or template.startswith("${XDG_CONFIG_HOME}")


def select_templates(entry: Entry, platform: str) -> tuple[list[str], list[str]]:
    """返回 (目标模板列表, 备注)。缺省时回退到类 Unix 的 mac 模板。"""
    notes: list[str] = []
    own = list(getattr(entry, platform, []) or []) if platform in ("mac", "windows", "wsl") else []
    if platform == "linux":
        own = list(entry.wsl)
    if own:
        return own, notes
    fallback = [t for t in entry.mac if _unix_like(t)]
    if fallback:
        notes.append("path-fallback：目标平台无模板，回退到类 Unix 模板")
    return fallback, notes


def _root_of(template: str, kind: str) -> str:
    """把模板归一到「目录」层级：file/shell_block 取父目录，glob 取 glob 根，dir 原样。"""
    if kind == "glob":
        return glob_root(template)
    if kind in ("file", "shell_block") and "/" in template:
        return template.rsplit("/", 1)[0]
    return template


def host_platform() -> str:
    return detect_target("auto")


def can_touch(ctx: TargetContext) -> bool:
    """当前主机能否真正读写该目标平台的路径（跨平台 dry-run 时为 False）。"""
    host = host_platform()
    if host == ctx.platform:
        return True
    return {host, ctx.platform} <= {"wsl", "linux"}


def _components(template: str) -> list[str]:
    return [c for c in template.replace("\\", "/").split("/") if c and not c.startswith("${")]


def _basename(template: str) -> str:
    return template.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _suffix_score(a: list[str], b: list[str]) -> int:
    """从路径末尾往前数相同组件数（basename 相同即 1 分）。"""
    score = 0
    for x, y in zip(reversed(a), reversed(b)):
        if x != y:
            break
        score += 1
    return score


def _legacy_rel(item: ManifestItem) -> str:
    parts = item.id.split("/", 2)
    rel = parts[2] if len(parts) > 2 else ""
    return _HASH_SUFFIX.sub("", rel)


def _derive_root(source_path: str, rel: str) -> str:
    if rel and source_path.endswith(rel):
        return source_path[: -len(rel)].rstrip("/") or "/"
    return ""


def resolve_target_path(item: ManifestItem, entry: Entry,
                        ctx: TargetContext) -> tuple[str | None, list[str]]:
    """把 manifest 条目映射到目标机路径（返回字符串，分隔符按目标平台）。

    匹配顺序：路径后缀得分最高者（含 basename）→ 模板下标兜底 → 放弃（MANUAL）。
    """
    notes: list[str] = []
    templates, tnotes = select_templates(entry, ctx.platform)
    notes.extend(tnotes)
    if not templates:
        return None, notes + ["目标平台无路径模板"]

    rel = item.target_rel or _legacy_rel(item)
    src_root = item.source_template or _derive_root(item.source_path, rel)
    if src_root and rel and src_root.endswith(rel):
        src_root = src_root[: -len(rel)].rstrip("/") or "/"   # file 型模板取其所在目录
    if not src_root:
        return None, notes + ["无法推导源路径根"]

    src_parts = _components(src_root)
    roots = [_root_of(t, item.kind) for t in templates]
    # 打分：文件名是否就是 rel（file/shell_block 的关键区分）+ 目录后缀匹配长度
    scored = sorted(
        (((1 if rel and _basename(t) == rel else 0), _suffix_score(src_parts, _components(r)), r)
         for t, r in zip(templates, roots)),
        key=lambda item_: (item_[0], item_[1]), reverse=True)
    best = (scored[0][0], scored[0][1])
    if best > (0, 0):
        cands = [entry_ for entry_ in scored if (entry_[0], entry_[1]) == best]
        chosen = cands[0][2]
        if len(cands) > 1:
            notes.append("多个目标模板同分，取第一个")
    else:
        src_roots = [_root_of(t, item.kind) for t in entry.mac]
        if len(roots) == len(src_roots) and src_root in src_roots:
            chosen = roots[src_roots.index(src_root)]
            notes.append("path-fallback：按模板下标映射")
        else:
            return None, notes + [f"无法映射目标模板（源 {src_root}）"]

    expanded = expand(chosen, ctx)
    leftover = [ph for ph in PLACEHOLDERS if ph in expanded]
    if leftover:
        return None, notes + [f"目标平台不支持占位符：{' '.join(leftover)}"]

    root = to_platform_path(expanded, ctx)
    if root.endswith(ctx.sep) and len(root) > len(ctx.sep):
        root = root[: -len(ctx.sep)]
    rel_native = rel if ctx.sep == "/" else rel.replace("/", ctx.sep)
    return f"{root}{ctx.sep}{rel_native}", notes
