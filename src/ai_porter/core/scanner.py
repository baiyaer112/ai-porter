"""按 Adapter 扫描本机 AI 资产（只读）。"""
from __future__ import annotations

import fnmatch
import glob as globmod
import hashlib
import os
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from ai_porter.core.models import Adapter, Entry
from ai_porter.core.paths import PathContext, glob_root, render

DEFAULT_SKIP_DIRS = {
    "node_modules", ".git", ".venv", "venv", "__pycache__", ".cache", "Caches",
    "cache", "logs", "tmp", ".tmp", "workspaceStorage", "CachedData", "Code Cache",
}


@dataclass
class ScannedFile:
    path: Path
    rel: str
    size: int
    mode: int
    mtime: float
    template: str = ""      # 产出该文件的源路径模板（根）
    logical: str = ""       # 逻辑相对路径（rel 去重加哈希前的原值）

    def sha256(self) -> str:
        h = hashlib.sha256()
        with self.path.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()


@dataclass
class SyntheticPayload:
    """由 shell 标记块或命令输出生成的载荷（不对应单一磁盘文件）。"""

    rel: str
    text: str
    shell_sources: list[dict] = field(default_factory=list)
    source: str = ""
    template: str = ""
    logical: str = ""


@dataclass
class ScannedEntry:
    adapter: Adapter
    entry: Entry
    root: Path | None = None
    files: list[ScannedFile] = field(default_factory=list)
    synthetic: list[SyntheticPayload] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)

    @property
    def total_size(self) -> int:
        return sum(f.size for f in self.files) + sum(len(s.text.encode()) for s in self.synthetic)

    @property
    def payload_count(self) -> int:
        return len(self.files) + len(self.synthetic)


@dataclass
class ScanResult:
    platform: str
    adapters: list[Adapter]
    entries: list[ScannedEntry]
    detected: dict[str, bool]

    @property
    def by_adapter(self) -> dict[str, list[ScannedEntry]]:
        out: dict[str, list[ScannedEntry]] = {}
        for se in self.entries:
            out.setdefault(se.adapter.id, []).append(se)
        return out


def match_path(rel: str, pattern: str) -> bool:
    if fnmatch.fnmatch(rel, pattern):
        return True
    return pattern.startswith("**/") and fnmatch.fnmatch(rel, pattern[3:])


def _keep(rel: str, entry: Entry) -> bool:
    if not any(match_path(rel, p) for p in entry.include):
        return False
    return not any(match_path(rel, p) for p in entry.exclude)


def _templates(obj: Adapter | Entry, platform: str) -> list[str]:
    values = list(getattr(obj, platform, []) or [])
    if not values and platform == "wsl":   # WSL2 下多数 CLI 配置与 mac 同构
        values = list(getattr(obj, "mac", []) or [])
    return values


def _add_file(se: ScannedEntry, path: Path, rel: str, template: str = "") -> None:
    try:
        st = path.stat()
    except OSError:
        se.skipped.append((rel, "无法读取"))
        return
    if st.st_size > se.entry.max_file_size:
        se.skipped.append((rel, f"超过 max_file_size（{st.st_size} B）"))
        return
    se.files.append(ScannedFile(path, rel, st.st_size, stat.S_IMODE(st.st_mode), st.st_mtime,
                                template=template, logical=rel))


def _walk_dir(se: ScannedEntry, root: Path, template: str = "") -> None:
    for dirpath, dirnames, filenames in os.walk(root, topdown=True):
        dp = Path(dirpath)
        rel_dir = "" if dp == root else dp.relative_to(root).as_posix()
        keep_dirs = []
        for d in dirnames:
            if d in DEFAULT_SKIP_DIRS:
                continue
            probe = f"{rel_dir}/{d}/_" if rel_dir else f"{d}/_"
            if any(match_path(probe, p) for p in se.entry.exclude):
                continue
            keep_dirs.append(d)
        dirnames[:] = keep_dirs
        for fn in filenames:
            rel = f"{rel_dir}/{fn}" if rel_dir else fn
            if _keep(rel, se.entry):
                _add_file(se, dp / fn, rel, template)


def _glob_base(template: str) -> str:
    idx = min([i for i, ch in enumerate(template) if ch in "*?["] or [len(template)])
    return template[:idx].rsplit("/", 1)[0] or "/"


def _scan_shell_block(se: ScannedEntry, ctx: PathContext) -> None:
    entry = se.entry
    start_m, end_m = (entry.markers + ["", ""])[:2]
    for template in _templates(entry, ctx.platform):
        path = Path(render(template, ctx))
        if not path.is_file():
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        picked: list[tuple[int, str, bool]] = []
        in_block = False
        for idx, line in enumerate(lines, 1):
            s = line.strip()
            if start_m and s == start_m:
                in_block = True
                picked.append((idx, line, True))
                continue
            if end_m and s == end_m:
                in_block = False
                picked.append((idx, line, True))
                continue
            if in_block:
                picked.append((idx, line, True))
            elif entry.match and re.search(entry.match, line):
                picked.append((idx, line, False))
        if not picked:
            continue
        body = "\n".join(line for _, line, _ in picked)
        if start_m and end_m:
            text = f"{start_m}\n{body}\n{end_m}\n"
        else:
            text = body + "\n"
        se.synthetic.append(SyntheticPayload(
            rel=path.name,
            text=text,
            source=str(path),
            template=template,
            logical=path.name,
            shell_sources=[{
                "file": str(path),
                "start_line": picked[0][0],
                "end_line": picked[-1][0],
                "in_block": any(flag for _, _, flag in picked),
            }],
        ))


def _scan_command(se: ScannedEntry) -> None:
    spec = se.entry.command
    if spec is None:
        se.skipped.append((se.entry.id, "kind=command 缺少 command.list"))
        return
    if not shutil.which(spec.list[0]):
        se.skipped.append((spec.list[0], "命令不存在"))
        return
    try:
        proc = subprocess.run(spec.list, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        se.skipped.append((" ".join(spec.list), f"执行失败: {exc}"))
        return
    out = (proc.stdout or "").strip()
    if not out:
        se.skipped.append((" ".join(spec.list), "输出为空"))
        return
    se.synthetic.append(SyntheticPayload(rel=f"{se.entry.id}.txt", text=out + "\n",
                                         source=" ".join(spec.list),
                                         logical=f"{se.entry.id}.txt"))


def scan_entry(adapter: Adapter, entry: Entry, ctx: PathContext) -> ScannedEntry:
    se = ScannedEntry(adapter=adapter, entry=entry)
    templates = _templates(entry, ctx.platform)
    if entry.kind == "command":
        _scan_command(se)
        return se
    if entry.kind == "shell_block":
        _scan_shell_block(se, ctx)
        return se
    if not templates:
        se.skipped.append((entry.id, f"当前平台 {ctx.platform} 无路径模板"))
        return se

    for template in templates:
        rendered = render(template, ctx)
        if entry.kind == "file":
            path = Path(rendered)
            if path.is_file():
                _add_file(se, path, path.name, template)
        elif entry.kind == "dir":
            root = Path(rendered)
            if root.is_dir():
                se.root = se.root or root
                _walk_dir(se, root, template)
        elif entry.kind == "glob":
            base = Path(_glob_base(rendered))
            for hit in sorted(globmod.glob(rendered, recursive=True)):
                path = Path(hit)
                if not path.is_file():
                    continue
                try:
                    rel = path.relative_to(base).as_posix()
                except ValueError:
                    rel = path.name
                if _keep(rel, entry):
                    _add_file(se, path, rel, glob_root(template))
    # 同一 entry 内 rel 重名时加短哈希，避免载荷互相覆盖（logical 保留原名）
    seen: dict[str, int] = {}
    for sf in se.files:
        seen[sf.rel] = seen.get(sf.rel, 0) + 1
    for sf in se.files:
        if seen[sf.rel] > 1:
            sf.rel = f"{sf.rel}.{hashlib.sha256(str(sf.path).encode()).hexdigest()[:6]}"
    return se


def count_secrets(se: ScannedEntry, max_files: int = 400) -> tuple[int, int]:
    """深度扫描：返回 (高置信命中数, 总命中数)。只统计数量，不回显明文。"""
    from ai_porter.core.jsonc import loads_jsonc
    from ai_porter.core.secrets import SecretScanner

    scanner = SecretScanner(se.entry.secrets)
    texts: list[str] = []
    for sf in se.files[:max_files]:
        try:
            raw = sf.path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        texts.append(raw.decode("utf-8", errors="replace"))
    texts += [s.text for s in se.synthetic]

    high = total = 0
    for text in texts:
        findings = None
        if se.entry.format in ("json", "jsonc"):
            try:
                findings = scanner.scan_structured(loads_jsonc(text))
            except Exception:  # noqa: BLE001
                findings = None
        if findings is None:
            findings = scanner.scan_text(text)
        total += len(findings)
        high += sum(1 for f in findings if f.conf == "high")
    return high, total


def is_detected(adapter: Adapter, ctx: PathContext) -> bool:
    for template in _templates(adapter.detect, ctx.platform):
        if Path(render(template, ctx)).exists():
            return True
    return any(shutil.which(cmd) for cmd in adapter.detect.commands)


def scan(adapters: list[Adapter], ctx: PathContext) -> ScanResult:
    entries: list[ScannedEntry] = []
    detected: dict[str, bool] = {}
    for adapter in adapters:
        detected[adapter.id] = is_detected(adapter, ctx)
        for entry in adapter.entries:
            se = scan_entry(adapter, entry, ctx)
            if se.files or se.synthetic or se.skipped:
                entries.append(se)
    return ScanResult(platform=ctx.platform, adapters=list(adapters), entries=entries, detected=detected)
