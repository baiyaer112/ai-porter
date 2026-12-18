"""Phase 2 端到端沙箱测试：基于 make_fixture_home + --home 隔离。

覆盖：Mac→Mac 导入、Mac→Windows 路径与 npx→cmd /c、WSL2 与 Windows 分离导入、
JSON 键名反向展开合并、JSONC 注释保留、redact 回填告警、import→rollback 完好还原。
"""
from __future__ import annotations

import json
from pathlib import Path

from ai_porter.core.bundle import Bundle
from ai_porter.core.jsonc import loads_jsonc
from ai_porter.core.importer import run_import
from ai_porter.core.planner import ComputedPlan, compute_plan
from ai_porter.core.registry import Registry
from ai_porter.core.rollback import rollback
from ai_porter.core.target import build_target, can_touch

from conftest import CATEGORIES
from test_import_rollback import _state

PASSWORD = "correct-horse-battery"


def _compute(lab, bundle_path: Path, home: Path, *, platform: str = "mac",
             password: str | None = None, on_missing: str = "warn") -> ComputedPlan:
    ctx = build_target(platform, home=home)
    registry = Registry.load(user_dir=lab.home / ".ai-porter" / "adapters")
    with Bundle.open(bundle_path) as bundle:
        return compute_plan(bundle, registry, ctx, categories=CATEGORIES,
                            password=password, on_missing=on_missing)


def _import(lab, bundle_path: Path, home: Path, *, password: str | None = None,
            on_missing: str = "warn"):
    ctx = build_target("mac", home=home)
    registry = Registry.load(user_dir=lab.home / ".ai-porter" / "adapters")
    with Bundle.open(bundle_path) as bundle:
        computed = compute_plan(bundle, registry, ctx, categories=CATEGORIES,
                                password=password, on_missing=on_missing)
        result = run_import(bundle, computed, registry, ctx, on_missing=on_missing)
    return computed, result


# --------------------------------------------------------------------------- #
# Mac → Mac
# --------------------------------------------------------------------------- #


def test_e2e_mac_to_mac_import(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    target = tmp_path / "target"
    (target / ".claude").mkdir(parents=True)
    (target / ".claude" / "settings.json").write_text(
        json.dumps({"model": "old", "keepMe": True}), encoding="utf-8")

    _computed, result = _import(lab, out, target, password=PASSWORD)

    settings = json.loads((target / ".claude" / "settings.json").read_text())
    assert settings["keepMe"] is True                       # 目标机独有键保留
    assert settings["env"]["ANTHROPIC_BASE_URL"] == "https://api.example.com"
    assert settings["env"]["ANTHROPIC_AUTH_TOKEN"] in lab.planted.values()   # vault 回填
    assert str(target) in settings["hooks"]["Stop"][0]["command"]            # 路径展开到新家目录

    for path in result.written:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        assert "${HOME}" not in text, f"残留占位符：{path}"


def test_e2e_json_key_reverse_expansion(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    target = tmp_path / "target"
    target.mkdir()
    (target / ".claude.json").write_text(
        json.dumps({"projects": {str(target / "code" / "other"): {"history": []}}}),
        encoding="utf-8")

    _import(lab, out, target, password=PASSWORD)

    projects = json.loads((target / ".claude.json").read_text())["projects"]
    keys = set(projects)
    assert str(target / "code" / "proj-a") in keys
    assert str(target / "code" / "proj-b") in keys
    assert str(target / "code" / "other") in keys             # 目标机独有的项目保留
    assert not any("${" in key for key in keys)               # 没有未展开的 key


def test_e2e_jsonc_merge_keeps_target_comments(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    target = tmp_path / "target"
    settings = target / "Library" / "Application Support" / "Cursor" / "User" / "settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text('{\n  // 目标机自己的注释\n  "editor.fontSize": 12,\n'
                        '  "targetOnly": 1,\n}\n', encoding="utf-8")

    computed, _result = _import(lab, out, target, password=PASSWORD)

    text = settings.read_text(encoding="utf-8")
    assert "// 目标机自己的注释" in text
    data = loads_jsonc(text)
    assert data["targetOnly"] == 1                          # 目标机独有键保留
    assert data["editor.fontSize"] == 14                     # bundle 覆盖同名键
    action = next(a for a in computed.result.actions
                  if a.item_id.startswith("cursor-app/user-settings"))
    assert "comments-may-reformat" not in action.warnings


# --------------------------------------------------------------------------- #
# Mac → Windows / WSL2
# --------------------------------------------------------------------------- #


def test_e2e_mac_to_windows_paths_and_cmd_wrapper(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    computed = _compute(lab, out, tmp_path / "winhome", platform="windows", password=PASSWORD)
    plan = computed.result

    targets = [a.target_path for a in plan.actions if a.target_path]
    assert targets and all("\\" in t and "/" not in t for t in targets)
    assert any("AppData\\Roaming\\Claude" in t for t in targets)
    assert any(a.adapter == "launchd" and a.action == "MANUAL" for a in plan.actions)

    mcp_text = next(text for item_id, text in computed.texts.items()
                    if item_id.startswith("cursor-app/user-mcp"))
    assert '"command": "cmd"' in mcp_text and '"/c"' in mcp_text
    assert '"command": "npx"' not in mcp_text
    kinds = {c.kind for a in plan.actions for c in a.conversions}
    assert "mcp_command_spec" in kinds


def test_e2e_wsl_and_windows_split(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    wsl = _compute(lab, out, tmp_path / "wslhome", platform="wsl", password=PASSWORD).result
    win = _compute(lab, out, tmp_path / "winhome", platform="windows", password=PASSWORD).result

    # WSL2：GUI 客户端（Application Support）不适用，CLI Agent 与 shell 配置照常迁移
    wsl_gui = [a for a in wsl.actions if a.adapter in ("claude-desktop", "cursor-app")]
    assert wsl_gui and all(a.action == "MANUAL" for a in wsl_gui)
    wsl_cli = [a for a in wsl.actions if a.adapter in ("claude-code", "shell-ai-env")
               and a.action != "MANUAL"]
    assert wsl_cli and any(a.target_path and a.target_path.endswith(".zshrc") for a in wsl_cli)

    # 原生 Windows：GUI 客户端落到 %APPDATA%，两者互不干扰
    win_gui = [a for a in win.actions if a.adapter in ("claude-desktop", "cursor-app")]
    assert win_gui and all(a.action != "MANUAL" for a in win_gui)


# --------------------------------------------------------------------------- #
# redact 回填与回滚
# --------------------------------------------------------------------------- #


def test_e2e_redact_backfill_and_manual(lab, run_export, tmp_path, monkeypatch):
    out, _ = run_export("redact")
    target = tmp_path / "target"
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "env-provided-token")

    computed, result = _import(lab, out, target, on_missing="warn")
    plan = computed.result

    assert plan.unresolved_secrets
    assert "ANTHROPIC_AUTH_TOKEN" not in plan.unresolved_secrets      # 环境变量已补齐
    for action in plan.actions:
        if action.missing_secrets and action.format in ("json", "jsonc", "toml", "yaml", "ini"):
            assert action.action == "MANUAL"                          # 结构化文件不落盘
        if action.action in ("CREATE", "MERGE", "REPLACE") and action.target_path:
            content = Path(action.target_path).read_text(encoding="utf-8", errors="replace")
            if action.format in ("json", "jsonc", "toml", "yaml", "ini"):
                assert "{{" not in content

    manual = result.manual_path.read_text(encoding="utf-8")
    assert "未填充满的密钥" in manual
    for name in plan.unresolved_secrets:
        assert name in manual


def test_e2e_import_rollback_restores_everything(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    target = tmp_path / "target"
    (target / ".claude").mkdir(parents=True)
    (target / ".claude" / "settings.json").write_text('{"model": "old"}\n', encoding="utf-8")
    before = _state(target)

    _computed, result = _import(lab, out, target, password=PASSWORD)
    assert _state(target) != before

    rb = rollback(result.backup_dir)
    assert not rb.errors
    assert _state(target) == before

    manifest = json.loads((result.backup_dir / "rollback_manifest.json").read_text())
    for directory in manifest["created_dirs"]:
        assert not Path(directory).exists()                          # 本次新建的目录全部清理


def test_e2e_cross_platform_import_is_refused(lab, run_export, tmp_path):
    out, _ = run_export("vault", password=PASSWORD)
    ctx = build_target("windows", home=tmp_path / "winhome")
    assert can_touch(ctx) is False
    registry = Registry.load(user_dir=lab.home / ".ai-porter" / "adapters")
    with Bundle.open(out) as bundle:
        computed = compute_plan(bundle, registry, ctx, categories=CATEGORIES, password=PASSWORD)
        try:
            run_import(bundle, computed, registry, ctx)
        except Exception as exc:                                     # noqa: BLE001
            assert "无法写入" in str(exc)
        else:
            raise AssertionError("跨平台 import 必须被拒绝")
