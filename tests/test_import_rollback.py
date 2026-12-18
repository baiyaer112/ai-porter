"""import / rollback 闭环冒烟测试（完整端到端用例在 Step 2.4 补齐）。"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from ai_porter.core.bundle import Bundle
from ai_porter.core.importer import ImportAborted, run_import
from ai_porter.core.planner import compute_plan
from ai_porter.core.registry import Registry
from ai_porter.core.rollback import list_backups, rollback
from ai_porter.core.target import build_target

from conftest import CATEGORIES

PASSWORD = "correct-horse-battery"


def _state(home: Path) -> dict[str, tuple[str, str]]:
    """目标机状态快照（排除 .ai-porter 自身）：相对路径 → (sha256, 权限位)。"""
    out: dict[str, tuple[str, str]] = {}
    for path in sorted(home.rglob("*")):
        if ".ai-porter" in path.parts:
            continue
        if path.is_file():
            out[path.relative_to(home).as_posix()] = (
                hashlib.sha256(path.read_bytes()).hexdigest(), oct(path.stat().st_mode & 0o777))
    return out


def _do_import(lab, bundle_path: Path, target_home: Path, *, password=None, on_missing="warn",
               apply_runtime=False):
    ctx = build_target("mac", home=target_home)
    registry = Registry.load(user_dir=lab.home / ".ai-porter" / "adapters")
    with Bundle.open(bundle_path) as bundle:
        computed = compute_plan(bundle, registry, ctx, categories=CATEGORIES,
                                password=password, on_missing=on_missing)
        result = run_import(bundle, computed, registry, ctx, on_missing=on_missing,
                            apply_runtime=apply_runtime)
    return result, computed


def test_import_then_rollback_restores_exact_state(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    target = tmp_path / "target"
    (target / ".claude").mkdir(parents=True)
    existing = target / ".claude" / "settings.json"
    existing.write_text('{"model": "old", "keep": true}\n', encoding="utf-8")
    existing.chmod(0o600)
    before = _state(target)

    result, computed = _do_import(lab, out, target, password=PASSWORD)
    assert not result.errors
    assert result.written and result.modified and result.created
    assert _state(target) != before

    manifest = json.loads((result.backup_dir / "rollback_manifest.json").read_text())
    assert manifest["bundle_id"] == computed.result.bundle_id
    assert {e["action"] for e in manifest["entries"]} <= {"modified", "created"}

    rb = rollback(result.backup_dir)
    assert not rb.errors
    assert _state(target) == before                      # 内容与权限位都还原
    assert rb.restored and rb.deleted


def test_backup_manifest_and_manual_contain_no_secrets(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    target = tmp_path / "target"
    (target / ".claude").mkdir(parents=True)
    (target / ".claude" / "settings.json").write_text('{"model": "old"}\n', encoding="utf-8")

    result, _ = _do_import(lab, out, target, password=PASSWORD)
    assert result.manual_path and result.manual_path.is_file()
    assert result.runtime_script and result.runtime_script.is_file()

    blob = (result.backup_dir / "rollback_manifest.json").read_text() + result.manual_path.read_text()
    for name, value in lab.planted.items():
        assert value not in blob, f"报告泄露明文：{name}"


def test_manual_entries_are_never_written(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    result, computed = _do_import(lab, out, tmp_path / "target", password=PASSWORD)
    written = " ".join(result.written)
    assert "auth.json" not in written and "id_rsa" not in written
    assert "team-keys" not in written and "live-state" not in written
    # 源侧 merge=manual 的条目在导出时就没打包，导入侧仍应把它们列进手册
    manual_ids = " ".join(r.id for r in computed.result.manual_items)
    assert "codex-cli/auth" in manual_ids and "ssh/private-keys" in manual_ids


def test_duplicate_targets_are_written_once(lab, run_export, tmp_path):
    """file 型与 dir 型条目可能落到同一路径：只写一次，另一个标 SKIP。"""
    out, _ = run_export("vault", password=PASSWORD)
    result, computed = _do_import(lab, out, tmp_path / "target", password=PASSWORD)
    assert len(result.written) == len(set(result.written))
    dup = [a for a in computed.result.actions if a.reason.startswith("duplicate-target")]
    assert dup and all(a.action == "SKIP" for a in dup)


def test_rollback_skips_files_changed_after_import(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    target = tmp_path / "target"
    result, _ = _do_import(lab, out, target, password=PASSWORD)

    created = Path(result.created[0])
    created.write_text("用户后来改过\n", encoding="utf-8")

    cautious = rollback(result.backup_dir)
    assert created.exists() and any("导入后被改动" in s for s in cautious.skipped)

    forced = rollback(result.backup_dir, force=True)
    assert not created.exists() and str(created) in forced.deleted


def test_import_aborts_before_writing_when_secret_missing(lab, run_export, tmp_path):
    out, _ = run_export("redact")
    target = tmp_path / "target"
    with pytest.raises(ImportAborted):
        _do_import(lab, out, target, on_missing="fail")
    assert not (target / ".ai-porter").exists()        # 连备份目录都不应创建


def test_import_refuses_cross_platform(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    ctx = build_target("windows", home=tmp_path / "win")
    registry = Registry.load(user_dir=lab.home / ".ai-porter" / "adapters")
    with Bundle.open(out) as bundle:
        computed = compute_plan(bundle, registry, ctx, categories=CATEGORIES, password=PASSWORD)
        with pytest.raises(ImportAborted):
            run_import(bundle, computed, registry, ctx)
    assert not (tmp_path / "win" / ".ai-porter").exists()


def test_list_backups_reports_snapshots(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    target = tmp_path / "target"
    result, _ = _do_import(lab, out, target, password=PASSWORD)
    summaries = list_backups(target)
    assert summaries and summaries[0].backup_id == result.backup_dir.name
    assert summaries[0].created + summaries[0].modified == len(result.written)


def test_rollback_is_idempotent(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    target = tmp_path / "target"
    result, _ = _do_import(lab, out, target, password=PASSWORD)
    first = rollback(result.backup_dir)
    second = rollback(result.backup_dir)
    assert not first.errors and not second.errors
    assert second.restored == [] and second.deleted == []
    assert all("已" in s or "不存在" in s for s in second.skipped)
