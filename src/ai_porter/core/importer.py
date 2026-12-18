"""import：备份 → 原子写 → 回滚清单 → 目标机手册与 runtime 恢复脚本。

硬约束：
  * 写入前必须先备份；写入用同目录临时文件 + os.replace 原子替换。
  * rollback_manifest.json 与手册里绝不出现明文密钥。
  * runtime 清单默认只生成恢复脚本，只有 --apply-runtime 才真正执行。
"""
from __future__ import annotations

import hashlib
import os
import re
import shlex
import stat
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ai_porter.core.bundle import Bundle
from ai_porter.core.manual import render_manual
from ai_porter.core.models import RollbackEntry, RollbackManifest, RuntimeApplyRecord
from ai_porter.core.planner import ComputedPlan
from ai_porter.core.registry import Registry
from ai_porter.core.target import TargetContext, can_touch

WRITE_ACTIONS = ("CREATE", "MERGE", "REPLACE")
_TREE_CHARS = re.compile(r"^[\s│├└─┌┐┘┤┬┴┼]+")


class ImportAborted(Exception):
    """导入在落盘前被中止（跨平台、密钥未解析等）。"""


@dataclass
class ImportResult:
    backup_dir: Path
    written: list[str] = field(default_factory=list)
    created: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    manual_path: Path | None = None
    runtime_script: Path | None = None
    runtime_applied: list[RuntimeApplyRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def backups_root(home: Path) -> Path:
    return home / ".ai-porter" / "backups"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def atomic_write(path: Path, data: bytes, mode: int | None = None) -> None:
    """同目录临时文件 + fsync + os.replace，避免中途异常把配置文件写残。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.ai-porter-tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    if mode is not None:
        os.chmod(tmp, mode)
    os.replace(tmp, path)


def _ensure_dirs(path: Path) -> list[str]:
    """创建缺失的父目录，返回本次新建的目录（按创建顺序）。"""
    missing: list[Path] = []
    current = path
    while not current.exists():
        missing.append(current)
        if current.parent == current:
            break
        current = current.parent
    created: list[str] = []
    for directory in reversed(missing):
        directory.mkdir(mode=0o755)
        created.append(str(directory))
    return created


def _backup_rel(target: Path, home: Path) -> str:
    try:
        return target.relative_to(home).as_posix()
    except ValueError:
        safe = str(target).replace("\\", "/").lstrip("/").replace(":", "_")
        return f"_external/{safe}"


def _write_manifest(backup_dir: Path, manifest: RollbackManifest) -> None:
    path = backup_dir / "rollback_manifest.json"
    path.write_text(manifest.model_dump_json(indent=2, by_alias=True), encoding="utf-8")
    os.chmod(path, 0o600)


# --------------------------------------------------------------------------- #
# runtime 清单
# --------------------------------------------------------------------------- #


def runtime_names(ecosystem: str, text: str) -> list[str]:
    names: list[str] = []
    for raw in text.splitlines():
        line = _TREE_CHARS.sub("", raw).strip()
        if not line or line.startswith("#"):
            continue
        token = line.split()[0]
        if ecosystem == "npm-global":
            if "@" not in token:
                continue
            token = token[: token.rindex("@")]
        elif ecosystem == "cargo":
            if not re.match(r"^\S+\s+v\d", line):
                continue
        elif ecosystem == "uv-tool":
            if not re.match(r"^\S+\s+v?\d", line):
                continue
        if token:
            names.append(token)
    return names


def restore_commands(bundle: Bundle, plan, registry: Registry) -> list[tuple[str, str, list[str]]]:
    """返回 [(ecosystem, kind, argv)]；没有 restore 模板的条目 argv 为空。"""
    out: list[tuple[str, str, list[str]]] = []
    for record in plan.runtime:
        adapter = registry.get(record.ecosystem)
        entry = next((e for e in adapter.entries if e.id == record.kind), None) if adapter else None
        restore = entry.command.restore if entry and entry.command else []
        try:
            text = bundle.read(record.bundle_path).decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            text = ""
        for name in runtime_names(record.ecosystem, text):
            argv = [part.replace("{name}", name) for part in restore] if restore else []
            out.append((record.ecosystem, record.kind, argv))
    return out


def write_runtime_script(backup_dir: Path, ctx: TargetContext,
                         commands: list[tuple[str, str, list[str]]]) -> Path:
    if ctx.platform == "windows":
        path = backup_dir / "restore_runtime.ps1"
        lines = ["# ai-porter runtime 恢复脚本（默认不执行，请审阅后手动运行）",
                 "$ErrorActionPreference = 'Continue'", ""]
        for eco, kind, argv in commands:
            lines.append(f"# {eco}/{kind}")
            lines.append(" ".join(argv) if argv else "# 无 restore 模板，请手工安装")
    else:
        path = backup_dir / "restore_runtime.sh"
        lines = ["#!/usr/bin/env bash", "set -uo pipefail",
                 "# ai-porter runtime 恢复脚本（默认不执行，请审阅后手动运行）", ""]
        for eco, kind, argv in commands:
            lines.append(f"# {eco}/{kind}")
            lines.append(" ".join(shlex.quote(a) for a in argv) if argv
                         else "# 无 restore 模板，请手工安装")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(path, 0o700)
    return path


def _apply_runtime_command(eco: str, kind: str, argv: list[str],
                           backup_dir: Path) -> RuntimeApplyRecord:
    log = backup_dir / "runtime.log"
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=900)
        code, output = proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        code, output = 1, f"{exc}\n"
    with log.open("a", encoding="utf-8") as f:
        f.write(f"$ {' '.join(argv)}\n[exit {code}]\n{output}\n")
    return RuntimeApplyRecord(ecosystem=eco, kind=kind, command=" ".join(argv), returncode=code)


# --------------------------------------------------------------------------- #
# 主流程
# --------------------------------------------------------------------------- #


def run_import(bundle: Bundle, computed: ComputedPlan, registry: Registry, ctx: TargetContext, *,
               apply_runtime: bool = False, manual_out: Path | None = None,
               on_missing: str = "warn") -> ImportResult:
    plan = computed.result
    if not can_touch(ctx):
        raise ImportAborted(f"当前主机无法写入 {ctx.platform} 路径；跨平台仅支持 plan 预览")
    missing = sorted({n for a in plan.actions for n in a.missing_secrets})
    if on_missing == "fail" and missing:
        raise ImportAborted("存在未解析的密钥占位符（--on-missing-secret fail）：" + ", ".join(missing))

    backup_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = backups_root(ctx.home) / backup_id
    (backup_dir / "files").mkdir(parents=True, mode=0o700)
    os.chmod(backup_dir, 0o700)
    os.chmod(backup_dir / "files", 0o700)

    result = ImportResult(backup_dir=backup_dir)
    entries: list[RollbackEntry] = []
    created_dirs: list[str] = []

    for action in plan.actions:
        if action.action not in WRITE_ACTIONS or not action.target_path:
            result.skipped.append(action.item_id)
            continue
        text = computed.texts.get(action.item_id)
        if text is None:
            result.errors.append(f"{action.item_id}：缺少落盘内容")
            continue
        target = Path(action.target_path)
        data = text.encode("utf-8")
        new_sha = sha256_bytes(data)
        try:
            created_dirs.extend(_ensure_dirs(target.parent))
            if target.exists():
                original = target.read_bytes()
                rel = _backup_rel(target, ctx.home)
                backup_path = backup_dir / "files" / rel
                backup_path.parent.mkdir(parents=True, exist_ok=True)
                backup_path.write_bytes(original)
                mode = stat.S_IMODE(target.stat().st_mode)
                os.chmod(backup_path, mode)
                entries.append(RollbackEntry(
                    action="modified", target_path=str(target), backup_rel_path=f"files/{rel}",
                    original_sha256=sha256_bytes(original), new_sha256=new_sha,
                    original_mode=oct(mode)))
                result.modified.append(str(target))
            else:
                mode = int(computed.modes.get(action.item_id, "0o644"), 8)
                entries.append(RollbackEntry(action="created", target_path=str(target),
                                             new_sha256=new_sha))
                result.created.append(str(target))
            atomic_write(target, data, mode)
            result.written.append(str(target))
        except OSError as exc:
            result.errors.append(f"{action.item_id}：写入失败 {exc}")

    manifest = RollbackManifest(
        backup_id=backup_id, created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        bundle_id=plan.bundle_id, bundle_path=str(bundle.path), target_platform=ctx.platform,
        home=str(ctx.home), entries=entries, created_dirs=created_dirs,
        notes="rollback 只做文件级还原，不卸载 runtime 包")
    _write_manifest(backup_dir, manifest)

    commands = restore_commands(bundle, plan, registry)
    result.runtime_script = write_runtime_script(backup_dir, ctx, commands)
    if apply_runtime:
        for eco, kind, argv in commands:
            if not argv:
                continue
            record = _apply_runtime_command(eco, kind, argv, backup_dir)
            manifest.runtime.append(record)
            result.runtime_applied.append(record)
        _write_manifest(backup_dir, manifest)

    manual_path = manual_out or (backup_dir / "MIGRATION_MANUAL.md")
    manual_path.parent.mkdir(parents=True, exist_ok=True)
    manual_path.write_text(render_manual(plan, backup_dir=backup_dir,
                                         runtime_script=result.runtime_script,
                                         written=result.written, bundle_path=bundle.path,
                                         runtime_applied=result.runtime_applied),
                           encoding="utf-8")
    result.manual_path = manual_path
    return result
