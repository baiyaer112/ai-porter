"""Phase 2 核心引擎测试：安全读包、目标平台映射、反向展开与命令适配、合并器、密钥解析、plan。"""
from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from ai_porter.core.bundle import Bundle, BundleError
from ai_porter.core.jsonc_spans import scan_root_object
from ai_porter.core.merger import merge, merge_block, merge_json, merge_ssh_blocks, merge_text
from ai_porter.core.models import Entry, ManifestItem
from ai_porter.core.planner import PlanError, build_plan
from ai_porter.core.registry import Registry
from ai_porter.core.secrets_resolver import SecretResolver, parse_env_file
from ai_porter.core.target import (build_target, can_touch, detect_target, expand,
                                   looks_like_path, resolve_target_path, select_templates,
                                   to_platform_path)
from ai_porter.core.transforms import adapt_mcp, adapt_server, expand_doc, expand_text

from conftest import CATEGORIES, snapshot


def _item(**kwargs) -> ManifestItem:
    base = dict(id="demo/entry/c.json", adapter="demo", category="mcp", kind="file",
                format="json", merge="deep", source_path="${HOME}/x/c.json",
                bundle_path="payload/demo/entry/c.json", size=1, mode="0o644",
                mtime="2026-01-01T00:00:00+00:00", sha256="0" * 64, sensitive="low")
    base.update(kwargs)
    return ManifestItem(**base)


def _entry(**kwargs) -> Entry:
    base = dict(id="entry", kind="file", mac=["${HOME}/x"], windows=["${APPDATA}/x"],
                wsl=["${HOME}/x"], format="json", merge="deep")
    base.update(kwargs)
    return Entry(**base)


# --------------------------------------------------------------------------- #
# Zip Slip 防护
# --------------------------------------------------------------------------- #


def _zip_with(path: Path, members: list[tuple[str, bytes, bool]]) -> Path:
    with zipfile.ZipFile(path, "w") as z:
        for name, data, symlink in members:
            info = zipfile.ZipInfo(name)
            if symlink:
                info.external_attr = 0o120777 << 16
            z.writestr(info, data)
    return path


@pytest.mark.parametrize("name,data,symlink,token", [
    ("/etc/passwd", b"x", False, "绝对路径"),
    ("payload/../../evil.txt", b"x", False, "路径穿越"),
    ("payload/link", b"/etc/passwd", True, "软链接"),
    ("evil.txt", b"x", False, "非白名单"),
])
def test_zip_slip_members_rejected(tmp_path, name, data, symlink, token):
    bundle = _zip_with(tmp_path / "evil.aip", [(name, data, symlink)])
    with pytest.raises(BundleError) as exc:
        Bundle.open(bundle)
    assert token in str(exc.value)


def test_duplicate_members_rejected(tmp_path):
    bundle = _zip_with(tmp_path / "dup.aip", [("payload/a", b"1", False), ("payload/a", b"2", False)])
    with pytest.raises(BundleError) as exc:
        Bundle.open(bundle)
    assert "重复成员" in str(exc.value)


def test_bundle_open_reads_payload(run_export):
    out, manifest = run_export("redact")
    with Bundle.open(out) as bundle:
        assert bundle.manifest.bundle_id == manifest.bundle_id
        item = bundle.manifest.items[0]
        assert bundle.payload_text(item)
        assert bundle.vault_blob() is None


# --------------------------------------------------------------------------- #
# 目标平台与路径映射
# --------------------------------------------------------------------------- #


def test_detect_target_explicit_and_invalid():
    assert detect_target("mac") == "mac"
    assert detect_target("windows") == "windows"
    assert detect_target("wsl") == "wsl"
    with pytest.raises(ValueError):
        detect_target("solaris")


def test_build_target_matrix_and_sandbox(tmp_path):
    home = tmp_path / "home"
    mac = build_target("mac", home=home)
    assert mac.sep == "/" and mac.sandbox
    assert mac.value("${APP_SUPPORT}").endswith("Library/Application Support")
    assert mac.value("${XDG_CONFIG_HOME}").endswith(".config")

    win = build_target("windows", home=home)
    assert win.sep == "\\"
    assert win.value("${APPDATA}").endswith("AppData/Roaming")
    assert win.value("${APP_SUPPORT}") == win.value("${APPDATA}")

    wsl = build_target("wsl", home=home)
    assert wsl.value("${APP_SUPPORT}") is None      # WSL 无对应目录 → 判为不适用
    assert wsl.value("${XDG_CONFIG_HOME}").endswith(".config")


def test_expand_and_separator(tmp_path):
    win = build_target("windows", home=tmp_path / "home")
    assert expand("${HOME}/.claude", win).endswith(".claude")
    assert to_platform_path("/opt/x/y", win) == "\\opt\\x\\y"
    assert to_platform_path("https://example.com/a/b", win) == "https://example.com/a/b"
    assert looks_like_path("1/2") is False
    assert looks_like_path("-y") is False


def test_select_templates_fallback():
    entry = _entry(mac=["${HOME}/.claude", "${HOME}/Library/Application Support/X"])
    own, notes = select_templates(entry, "wsl")
    assert own == ["${HOME}/x"] and notes == []

    no_wsl = _entry(wsl=[])
    fallback, notes = select_templates(no_wsl, "wsl")
    assert fallback == ["${HOME}/x"] and any("path-fallback" in n for n in notes)

    app_only = _entry(mac=["${HOME}/Library/Application Support/X"], wsl=[], windows=[])
    assert select_templates(app_only, "wsl")[0] == []


def test_resolve_target_path_basename_and_fallback(tmp_path):
    ctx = build_target("windows", home=tmp_path / "home")
    entry = _entry(kind="dir",
                   mac=["${HOME}/Library/Application Support/Claude",
                        "${HOME}/Library/Application Support/Claude-3p"],
                   windows=["${APPDATA}/Claude", "${APPDATA}/Claude-3p"], wsl=[])
    item = _item(kind="dir",
                 source_path="${HOME}/Library/Application Support/Claude-3p/c.json",
                 source_template="${HOME}/Library/Application Support/Claude-3p",
                 target_rel="c.json")
    path, notes = resolve_target_path(item, entry, ctx)
    assert path is not None and "Claude-3p" in str(path) and not notes

    # 名称对不上但数量相同 → 下标兜底
    entry2 = _entry(kind="dir", mac=["${HOME}/a/one"], windows=["${APPDATA}/x/two"], wsl=[])
    item2 = _item(kind="dir", source_path="${HOME}/a/one/c.json",
                  source_template="${HOME}/a/one", target_rel="c.json")
    path2, notes2 = resolve_target_path(item2, entry2, ctx)
    assert path2 is not None and "two" in str(path2) and any("下标" in n for n in notes2)

    # 数量不同 → 放弃
    entry3 = _entry(kind="dir", mac=["${HOME}/a/one", "${HOME}/a/two"],
                    windows=["${APPDATA}/x/three"], wsl=[])
    item3 = _item(kind="dir", source_path="${HOME}/a/one/c.json",
                  source_template="${HOME}/a/one", target_rel="c.json")
    assert resolve_target_path(item3, entry3, ctx)[0] is None


def test_resolve_target_path_prefers_best_suffix_match(tmp_path):
    """真实导出里 file 型 source_template 是完整文件路径，且两个目标模板 basename 相同。"""
    ctx = build_target("windows", home=tmp_path / "home")
    entry = _entry(
        mac=["${HOME}/Library/Application Support/Claude/claude_desktop_config.json",
             "${HOME}/Library/Application Support/Claude-3p/claude_desktop_config.json"],
        windows=["${APPDATA}/Claude/claude_desktop_config.json",
                 "${APPDATA}/Claude-3p/claude_desktop_config.json"],
        wsl=[])
    item = _item(
        source_path="${HOME}/Library/Application Support/Claude-3p/claude_desktop_config.json",
        source_template="${HOME}/Library/Application Support/Claude-3p/claude_desktop_config.json",
        target_rel="claude_desktop_config.json")
    path, notes = resolve_target_path(item, entry, ctx)
    assert path is not None and "Claude-3p" in str(path)
    assert not notes


def test_target_path_uses_platform_separators(tmp_path):
    ctx = build_target("windows", home=tmp_path / "winhome")
    entry = _entry(mac=["${HOME}/x/c.json"], windows=["${APPDATA}/x/c.json"], wsl=[])
    item = _item(source_path="${HOME}/x/c.json", source_template="${HOME}/x/c.json",
                 target_rel="c.json")
    path, _notes = resolve_target_path(item, entry, ctx)
    assert path is not None and "\\" in path and "/" not in path
    assert can_touch(ctx) is False        # mac 主机上做 Windows dry-run，不碰文件系统


def test_resolve_target_path_wsl_rejects_app_support(tmp_path):
    ctx = build_target("wsl", home=tmp_path / "home")
    entry = _entry(mac=["${HOME}/Library/Application Support/X"], windows=[], wsl=[])
    item = _item(source_path="${HOME}/Library/Application Support/X/c.json",
                 source_template="${HOME}/Library/Application Support/X", target_rel="c.json")
    path, notes = resolve_target_path(item, entry, ctx)
    assert path is None


# --------------------------------------------------------------------------- #
# 反向展开与 Windows MCP 命令适配
# --------------------------------------------------------------------------- #


def test_expand_doc_keys_and_values(tmp_path):
    ctx = build_target("mac", home=tmp_path / "home")
    doc = {"projects": {"${HOME}/code/proj-a": {"history": []}},
           "args": ["${HOME}/code", "https://example.com/a/b"]}
    count, issues = expand_doc(doc, ctx)
    key = next(iter(doc["projects"]))
    assert key == str(tmp_path / "home" / "code" / "proj-a")
    assert doc["args"][0] == str(tmp_path / "home" / "code")
    assert doc["args"][1] == "https://example.com/a/b"      # URL 不动
    assert count == 2
    assert issues and "proj-a" in issues[0]                 # 目标机不存在 → path-not-found


def test_expand_text_windows_separators(tmp_path):
    ctx = build_target("windows", home=tmp_path / "home")
    text, _issues = expand_text('path = "${HOME}/code/data"\nurl = "https://a/b"\n', ctx)
    assert "\\code\\data" in text
    assert "https://a/b" in text


def test_adapt_server_windows_wraps_batch_runners(tmp_path):
    ctx = build_target("windows", home=tmp_path / "home")
    server = {"command": "${BREW_PREFIX}/bin/npx", "args": ["-y", "@fake/mcp", "${HOME}/code"]}
    conversions, missing = adapt_server(server, ctx, "$.mcpServers.demo")
    assert server["command"] == "cmd"
    assert server["args"][:3] == ["/c", "npx", "-y"]
    assert any(c.kind == "mcp_command_spec" for c in conversions)
    assert any(c.kind == "executable" for c in conversions)

    # 幂等：已经是 cmd /c 时不再套娃
    again, _ = adapt_server(server, ctx, "$.mcpServers.demo")
    assert server["command"] == "cmd" and server["args"][:2] == ["/c", "npx"]
    assert not any(c.kind == "mcp_command_spec" for c in again)


def test_adapt_server_reports_missing_command(tmp_path):
    ctx = build_target("mac", home=tmp_path / "home")
    server = {"command": "definitely-not-installed-xyz", "args": []}
    _conv, missing = adapt_server(server, ctx, "$.mcpServers.demo")
    assert "definitely-not-installed-xyz" in missing


def test_adapt_mcp_default_only_on_windows(tmp_path):
    entry = _entry()
    doc = {"mcpServers": {"demo": {"command": "npx", "args": []}}}
    mac = build_target("mac", home=tmp_path / "home")
    assert adapt_mcp(doc, mac, entry, "mcp", "json").conversions == []

    win = build_target("windows", home=tmp_path / "home")
    result = adapt_mcp(doc, win, entry, "mcp", "json")
    assert doc["mcpServers"]["demo"]["command"] == "cmd"
    assert result.conversions


# --------------------------------------------------------------------------- #
# JSONC 与合并器
# --------------------------------------------------------------------------- #

JSONC = """{
  // 用户偏好：注释必须保留
  "editor.fontSize": 14,
  "mcp.servers": {
    "demo": { "command": "npx" }
  },
}
"""


def test_scan_root_object_locates_members():
    spans = scan_root_object(JSONC)
    assert spans is not None
    assert [m.key for m in spans.members] == ["editor.fontSize", "mcp.servers"]
    assert spans.duplicates is False
    assert JSONC[spans.members[0].value_start:spans.members[0].value_end] == "14"


def test_merge_keys_jsonc_preserves_comments():
    outcome = merge_json("keys", "jsonc", JSONC, json.dumps({"newKey": {"a": 1}}))
    assert outcome.action == "MERGE"
    assert "// 用户偏好：注释必须保留" in outcome.text
    assert '"newKey"' in outcome.text
    assert outcome.warnings == []


def test_merge_deep_jsonc_replaces_only_changed_member():
    outcome = merge_json("deep", "jsonc", JSONC,
                         json.dumps({"editor.fontSize": 16, "extra": True}))
    assert outcome.action == "MERGE"
    assert '"editor.fontSize": 16' in outcome.text
    assert "注释必须保留" in outcome.text
    assert '"extra": true' in outcome.text


def test_merge_jsonc_falls_back_when_member_has_comment():
    target = '{\n  "a": { // 内部注释\n    "x": 1\n  }\n}\n'
    outcome = merge_json("deep", "jsonc", target, json.dumps({"a": {"x": 2}}))
    assert outcome.action == "MERGE"
    assert "comments-may-reformat" in outcome.warnings


def test_merge_conflict_policies():
    target = json.dumps({"a": 1, "keep": "target"})
    source = json.dumps({"a": 2, "keep": "bundle", "new": True})
    over = merge_json("deep", "json", target, source, "overwrite")
    keep = merge_json("deep", "json", target, source, "keep-target")
    assert json.loads(over.text)["a"] == 2
    assert json.loads(keep.text)["a"] == 1
    assert json.loads(keep.text)["new"] is True      # 目标机没有的键照常新增
    assert over.conflicts and keep.conflicts


def test_merge_arrays_dedupe_and_identity():
    target = json.dumps({"list": ["a", "b"], "servers": [{"name": "x", "v": 1}]})
    source = json.dumps({"list": ["b", "c"], "servers": [{"name": "x", "v": 2},
                                                        {"name": "y", "v": 3}]})
    merged = json.loads(merge_json("deep", "json", target, source).text)
    assert merged["list"] == ["a", "b", "c"]
    assert [s["name"] for s in merged["servers"]] == ["x", "y"]
    assert merged["servers"][0]["v"] == 2


def test_merge_modes_dispatch():
    assert merge("replace", "json", None, "{}").action == "CREATE"
    assert merge("replace", "json", "{}", "{}").action == "REPLACE"
    assert merge("skip-if-exists", "json", "{}", "{}").action == "SKIP"
    assert merge("skip-if-exists", "json", None, "{}").action == "CREATE"
    assert merge("manual", "json", None, "{}").action == "MANUAL"


def test_merge_text_blocks_toml():
    target = 'model = "old"\nkeep = 1\n'
    source = 'model = "new"\nadded = 2\n'
    keys = merge_text("keys", "toml", target, source)
    assert keys.action == "MERGE" and 'keep = 1' in keys.text and 'added = 2' in keys.text
    assert 'model = "old"' in keys.text            # keys 不动已存在的键

    deep = merge_text("deep", "toml", target, source)
    assert 'model = "new"' in deep.text and "keep = 1" in deep.text


def test_merge_block_is_idempotent_and_never_overwrites_rc():
    markers = ("# >>> ai-porter:demo:entry >>>", "# <<< ai-porter:demo:entry <<<")
    rc = "# 用户原有内容\nexport FOO=1\n"
    block = "# >>> ai-porter:demo:entry >>>\nexport ANTHROPIC_AUTH_TOKEN=\"x\"\n# <<< ai-porter:demo:entry <<<\n"

    first = merge_block(rc, block, markers)
    assert first.action == "MERGE"
    assert "用户原有内容" in first.text and "export FOO=1" in first.text

    again = merge_block(first.text, block, markers)
    assert again.action == "SKIP" and again.reason == "block-unchanged"

    changed = merge_block(first.text, block.replace('"x"', '"y"'), markers)
    assert changed.action == "MERGE" and first.text.count("ai-porter:demo:entry") == \
        changed.text.count("ai-porter:demo:entry")


def test_merge_block_requires_end_anchor():
    markers = ("# >>> a >>>", "# <<< a <<<")
    broken = "# >>> a >>>\nexport X=1\n"
    assert merge_block(broken, "export Y=2\n", markers).action == "MANUAL"


def test_merge_ssh_blocks_keeps_existing_hosts():
    target = "Host demo\n  HostName 10.0.0.1\n"
    bundle = "Host demo\n  HostName 10.0.0.9\n\nHost new\n  HostName 10.0.0.2\n"
    outcome = merge_ssh_blocks(target, bundle)
    assert outcome.action == "MERGE"
    assert "10.0.0.1" in outcome.text and "10.0.0.9" not in outcome.text
    assert "Host new" in outcome.text
    assert outcome.conflicts


# --------------------------------------------------------------------------- #
# 密钥解析
# --------------------------------------------------------------------------- #


def test_resolver_priority_and_no_plaintext(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("FROM_FILE=file-value\nSHARED=file\n", encoding="utf-8")
    monkeypatch.setenv("SHARED", "env")

    resolver = SecretResolver(mode="redact", env_file=env_file, on_missing="warn")
    text, res = resolver.resolve_text("a={{FROM_FILE}} b={{SHARED}} c={{MISSING}}")
    assert "a=file-value" in text and "b=env" in text and "c={{MISSING}}" in text
    assert res.unresolved == ["MISSING"]
    assert "file-value" not in repr(res) and "env" not in repr(res)

    assert parse_env_file(env_file)["FROM_FILE"] == "file-value"


def test_resolver_vault_and_prompt():
    vault = {"{{TOKEN}}": "s3cret-value"}
    resolver = SecretResolver(mode="vault", vault=vault, on_missing="fail")
    text, res = resolver.resolve_text("x={{TOKEN}}")
    assert text == "x=s3cret-value" and res.unresolved == []

    asked: list[str] = []

    def prompt(name: str) -> str | None:
        asked.append(name)
        return "typed" if name == "A" else None

    r2 = SecretResolver(mode="redact", on_missing="prompt", prompt_fn=prompt)
    text2, res2 = r2.resolve_text("{{A}} {{B}}")
    assert text2 == "typed {{B}}" and asked == ["A", "B"] and res2.unresolved == ["B"]


def test_resolver_resolves_doc_keys_and_values():
    resolver = SecretResolver(mode="vault", vault={"{{K}}": "v"})
    doc = {"env": {"K": "{{K}}"}, "list": ["{{K}}"]}
    res = resolver.resolve_doc(doc)
    assert doc["env"]["K"] == "v" and doc["list"][0] == "v" and not res.unresolved


# --------------------------------------------------------------------------- #
# plan（只读）
# --------------------------------------------------------------------------- #


def _registry(lab):
    return Registry.load(user_dir=lab.home / ".ai-porter" / "adapters")


def test_plan_is_read_only(lab, run_export, tmp_path):
    out, _ = run_export("redact")
    target_home = tmp_path / "target"
    target_home.mkdir()
    ctx = build_target("mac", home=target_home)
    before_source, before_target = snapshot(lab.home), snapshot(target_home)

    with Bundle.open(out) as bundle:
        plan = build_plan(bundle, _registry(lab), ctx, categories=CATEGORIES, with_diff=True)

    assert snapshot(lab.home) == before_source
    assert snapshot(target_home) == before_target
    assert not (target_home / ".ai-porter").exists()
    assert plan.actions and plan.target_platform == "mac"


def test_plan_redact_unresolved_secret_downgrades_structured(lab, run_export, tmp_path):
    out, _ = run_export("redact")
    ctx = build_target("mac", home=tmp_path / "target")
    with Bundle.open(out) as bundle:
        plan = build_plan(bundle, _registry(lab), ctx, categories=CATEGORIES, on_missing="warn")

    structured = [a for a in plan.actions if a.format in ("json", "jsonc", "toml", "yaml")]
    assert structured, "fixture 应包含结构化条目"
    for action in structured:
        if action.missing_secrets:
            assert action.action == "MANUAL"
    assert plan.unresolved_secrets


def test_plan_vault_resolves_secrets(lab, run_export, tmp_path):
    out, _ = run_export("vault", password="correct-horse-battery")
    ctx = build_target("mac", home=tmp_path / "target")
    with Bundle.open(out) as bundle:
        plan = build_plan(bundle, _registry(lab), ctx, categories=CATEGORIES,
                          password="correct-horse-battery")
    assert not plan.unresolved_secrets
    assert not any(a.missing_secrets for a in plan.actions)


def test_plan_vault_requires_password(lab, run_export, tmp_path):
    out, _ = run_export("vault", password="correct-horse-battery")
    ctx = build_target("mac", home=tmp_path / "target")
    with Bundle.open(out) as bundle:
        with pytest.raises(PlanError):
            build_plan(bundle, _registry(lab), ctx, categories=CATEGORIES)
        with pytest.raises(PlanError):
            build_plan(bundle, _registry(lab), ctx, categories=CATEGORIES, password="wrong")


def test_plan_windows_maps_appdata_and_wraps_npx(lab, run_export, tmp_path):
    out, _ = run_export("vault", password="correct-horse-battery")
    ctx = build_target("windows", home=tmp_path / "winhome")
    with Bundle.open(out) as bundle:
        plan = build_plan(bundle, _registry(lab), ctx, categories=CATEGORIES,
                          password="correct-horse-battery")

    desktop = [a for a in plan.actions if a.adapter == "claude-desktop"]
    assert desktop and all("AppData" in (a.target_path or "") for a in desktop if a.target_path)
    conversions = [c for a in plan.actions for c in a.conversions]
    assert any(c.kind == "mcp_command_spec" for c in conversions)
    # WSL 不适用的条目在 Windows 侧仍应自动映射；macOS 专属（launchd）应降级
    launchd = [a for a in plan.actions if a.adapter == "launchd"]
    assert launchd and all(a.action == "MANUAL" for a in launchd)


def test_plan_marks_path_not_found(lab, run_export, tmp_path):
    out, _ = run_export("redact")
    ctx = build_target("mac", home=tmp_path / "target")
    with Bundle.open(out) as bundle:
        plan = build_plan(bundle, _registry(lab), ctx, categories=CATEGORIES)
    warnings = [w for a in plan.actions for w in a.warnings]
    assert any(w.startswith("path-not-found") for w in warnings)


def test_plan_diff_never_leaks_secrets(lab, run_export, tmp_path):
    out, _ = run_export("vault", password="correct-horse-battery")
    target_home = tmp_path / "target"
    (target_home / ".claude").mkdir(parents=True)
    (target_home / ".claude" / "settings.json").write_text('{"model": "old"}\n', encoding="utf-8")
    ctx = build_target("mac", home=target_home)

    with Bundle.open(out) as bundle:
        plan = build_plan(bundle, _registry(lab), ctx, categories=CATEGORIES,
                          password="correct-horse-battery", with_diff=True)

    diffs = "\n".join(a.diff or "" for a in plan.actions)
    assert diffs
    for name, value in lab.planted.items():
        assert value not in diffs, f"diff 泄露明文：{name}"
