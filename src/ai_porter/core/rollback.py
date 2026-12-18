"""rollback：按备份快照精确还原（文件级，不卸载 runtime 包）。"""
from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from ai_porter.core.importer import atomic_write, backups_root
from ai_porter.core.models import RollbackManifest


@dataclass
class BackupSummary:
    backup_id: str
    path: Path
    created_at: str
    bundle_id: str
    platform: str
    modified: int
    created: int


@dataclass
class RollbackResult:
    backup_id: str
    restored: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    removed_dirs: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class RollbackError(Exception):
    pass


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def list_backups(home: Path) -> list[BackupSummary]:
    root = backups_root(home)
    if not root.is_dir():
        return []
    out: list[BackupSummary] = []
    for directory in sorted(root.iterdir(), reverse=True):
        manifest_path = directory / "rollback_manifest.json"
        if not manifest_path.is_file():
            continue
        try:
            manifest = RollbackManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        out.append(BackupSummary(
            backup_id=manifest.backup_id, path=directory, created_at=manifest.created_at,
            bundle_id=manifest.bundle_id, platform=manifest.target_platform,
            modified=sum(1 for e in manifest.entries if e.action == "modified"),
            created=sum(1 for e in manifest.entries if e.action == "created")))
    return out


def rollback(backup_dir: Path, *, force: bool = False) -> RollbackResult:
    manifest_path = backup_dir / "rollback_manifest.json"
    if not manifest_path.is_file():
        raise RollbackError(f"不是有效的备份快照：{backup_dir}")
    manifest = RollbackManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
    result = RollbackResult(backup_id=manifest.backup_id)

    for entry in manifest.entries:
        target = Path(entry.target_path)
        if entry.action == "modified":
            backup = backup_dir / (entry.backup_rel_path or "")
            if not backup.is_file():
                result.errors.append(f"{target}：备份文件缺失（{entry.backup_rel_path}）")
                continue
            if not target.exists():
                # 导入后被用户删除：还原到导入前状态仍然应当把原文件放回去
                current = None
            else:
                current = _sha256(target.read_bytes())
            if current is not None and entry.original_sha256 and current == entry.original_sha256:
                result.skipped.append(f"{target}（已是导入前状态）")
                continue
            if current is not None and entry.new_sha256 and current != entry.new_sha256 and not force:
                result.skipped.append(f"{target}（导入后被改动，未覆盖；--force 可强制）")
                continue
            data = backup.read_bytes()
            mode = int(entry.original_mode, 8) if entry.original_mode else None
            try:
                atomic_write(target, data, mode)
                if mode is not None:
                    os.chmod(target, stat.S_IMODE(mode))
            except OSError as exc:
                result.errors.append(f"{target}：还原失败 {exc}")
                continue
            if entry.original_sha256 and _sha256(target.read_bytes()) != entry.original_sha256:
                result.errors.append(f"{target}：还原后校验失败")
                continue
            result.restored.append(str(target))
        else:  # created
            if not target.exists():
                result.skipped.append(f"{target}（已不存在）")
                continue
            current = _sha256(target.read_bytes())
            if entry.new_sha256 and current != entry.new_sha256 and not force:
                result.skipped.append(f"{target}（导入后被改动，未删除；--force 可强制）")
                continue
            try:
                target.unlink()
            except OSError as exc:
                result.errors.append(f"{target}：删除失败 {exc}")
                continue
            result.deleted.append(str(target))

    for directory in reversed(manifest.created_dirs):
        path = Path(directory)
        try:
            path.rmdir()
            result.removed_dirs.append(str(path))
        except OSError:
            pass   # 非空或已不存在：保留
    return result
