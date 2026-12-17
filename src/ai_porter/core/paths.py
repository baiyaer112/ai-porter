"""跨平台路径占位符：导出时标准化（绝对路径 → 占位符），扫描时渲染（占位符 → 本机路径）。"""
from __future__ import annotations

import os
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

PLACEHOLDERS = (
    "${HOME}",
    "${APP_SUPPORT}",
    "${XDG_CONFIG_HOME}",
    "${BREW_PREFIX}",
    "${APPDATA}",
    "${LOCALAPPDATA}",
    "${PROGRAMDATA}",
)

# 需要归一化为「命令名」的可执行文件（跨平台差异由导入侧处理）
RUNNERS = {
    "npx", "uvx", "node", "python", "python3", "uv", "bun", "deno",
    "pnpm", "yarn", "pipx", "pip", "git", "docker",
}

_TILDE_RE = re.compile(r"(?<![\w/])~/")


def current_platform() -> str:
    if sys.platform == "darwin":
        return "mac"
    if sys.platform == "win32":
        return "windows"
    return "wsl"


@dataclass
class PathContext:
    platform: str
    home: Path
    user: str
    brew_prefix: Path | None = None
    app_support: Path | None = None
    xdg_config: Path | None = None
    appdata: Path | None = None
    localappdata: Path | None = None
    programdata: Path | None = None

    def values(self) -> dict[str, str]:
        out = {"${HOME}": str(self.home)}
        for key, val in (
            ("${APP_SUPPORT}", self.app_support),
            ("${XDG_CONFIG_HOME}", self.xdg_config),
            ("${BREW_PREFIX}", self.brew_prefix),
            ("${APPDATA}", self.appdata),
            ("${LOCALAPPDATA}", self.localappdata),
            ("${PROGRAMDATA}", self.programdata),
        ):
            if val:
                out[key] = str(val)
        return out

    def prefix_map(self) -> list[tuple[str, str]]:
        """(占位符, 真实前缀)，按真实前缀长度降序，避免 home 抢先匹配子目录。"""
        pairs = [(ph, real) for ph, real in self.values().items()]
        return sorted(pairs, key=lambda kv: -len(kv[1]))


def build_context(platform: str | None = None, home: Path | str | None = None) -> PathContext:
    """构建路径上下文。

    home 优先级：显式参数 > 环境变量 AI_PORTER_HOME > Path.home()。
    显式覆盖用于测试沙箱与 Windows 对齐（Windows 下 Path.home() 只看 USERPROFILE）。
    """
    plat = platform or current_platform()
    if home is None:
        home = os.environ.get("AI_PORTER_HOME") or None
    home_path = Path(home).expanduser() if home else Path.home()
    ctx = PathContext(platform=plat, home=home_path,
                      user=os.environ.get("USER") or home_path.name)
    if plat == "mac":
        ctx.app_support = home_path / "Library" / "Application Support"
        ctx.xdg_config = home_path / ".config"
        for cand in ("/opt/homebrew", "/usr/local"):
            if Path(cand, "bin", "brew").exists():
                ctx.brew_prefix = Path(cand)
                break
    elif plat == "windows":
        ctx.appdata = Path(os.environ.get("APPDATA", home_path / "AppData" / "Roaming"))
        ctx.localappdata = Path(os.environ.get("LOCALAPPDATA", home_path / "AppData" / "Local"))
        ctx.programdata = Path(os.environ.get("PROGRAMDATA", "C:/ProgramData"))
        ctx.xdg_config = ctx.appdata
    else:  # wsl
        ctx.xdg_config = home_path / ".config"
        win_home = Path("/mnt/c/Users") / ctx.user
        if win_home.exists():
            ctx.appdata = win_home / "AppData" / "Roaming"
            ctx.localappdata = win_home / "AppData" / "Local"
            ctx.programdata = Path("/mnt/c/ProgramData")
    return ctx


def render(template: str, ctx: PathContext) -> str:
    """占位符 → 本机真实路径（扫描阶段使用）。"""
    out = template
    for ph, real in ctx.values().items():
        out = out.replace(ph, real)
    if out.startswith("~"):
        out = str(ctx.home) + out[1:]
    return out


def normalize(value: str, ctx: PathContext) -> str:
    """本机绝对路径 → 便携占位符（导出阶段使用）。非路径型字符串原样返回。"""
    if not isinstance(value, str) or not value:
        return value
    if value.startswith("~/"):
        return "${HOME}/" + value[2:]
    for ph, real in ctx.prefix_map():
        if value == real or value.startswith(real + os.sep) or value.startswith(real + "/"):
            return ph + value[len(real):]
    return value


def normalize_text(text: str, ctx: PathContext) -> str:
    """整段文本的路径标准化（仅用于声明了 `$` + kind=path 的文本型条目）。"""
    out = text
    for ph, real in ctx.prefix_map():
        out = out.replace(real, ph)
    return _TILDE_RE.sub("${HOME}/", out)


def normalize_executable(value: str, ctx: PathContext) -> str:
    """可执行文件路径归一化：brew 前缀 → ${BREW_PREFIX}；常见 runner → 纯命令名。"""
    if not isinstance(value, str) or not value:
        return value
    base = value.rsplit("/", 1)[-1]
    if ctx.brew_prefix and value.startswith(str(ctx.brew_prefix) + "/bin/"):
        return "${BREW_PREFIX}/bin/" + base
    if "/" in value or "\\" in value:
        if base in RUNNERS:
            return base
        return normalize(value, ctx)
    return value


def which(cmd: str) -> str | None:
    return shutil.which(cmd)


def glob_root(template: str) -> str:
    """把 glob 模板还原成根目录模板（未渲染），如 ${HOME}/.ssh/id_* -> ${HOME}/.ssh。"""
    idx = min([i for i, ch in enumerate(template) if ch in "*?["] or [len(template)])
    head = template[:idx]
    if head.endswith("/"):
        return head.rstrip("/") or "/"
    return head.rsplit("/", 1)[0] or "/"
