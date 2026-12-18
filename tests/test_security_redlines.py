"""A 组安全红线：导出产物里绝不能出现明文密钥、旧机器路径或永不打包的凭据。"""
# ai-porter-secret-guard: allow-fixture
from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from ai_porter.core.crypto import VaultError, decrypt_secrets
from ai_porter.core.secrets import BUILTIN_PATTERNS, is_placeholder

from conftest import ROOT, snapshot

STRONG = [(kind, pat) for kind, pat, conf in BUILTIN_PATTERNS if conf == "high"]


def _payload_blob(path: Path, include_vault: bool = False) -> bytes:
    with zipfile.ZipFile(path) as z:
        return b"".join(z.read(n) for n in z.namelist()
                        if include_vault or not n.startswith("vault/"))


def test_no_plaintext_secrets_in_redact_bundle(lab, run_export):
    """红线 1：植入的每一种假密钥都不得出现在 bundle 任何位置。"""
    out, manifest = run_export("redact")
    blob = _payload_blob(out, include_vault=True)
    leaked = [name for name, value in lab.planted.items() if value.encode() in blob]
    assert not leaked, f"明文密钥残留：{leaked}"

    text = blob.decode("utf-8", errors="replace")
    hits = [kind for kind, pat in STRONG
            if any(not is_placeholder(m.group(0)) for m in pat.finditer(text))]
    assert not hits, f"命中强特征：{hits}"
    assert manifest.mode == "redact"


def test_redact_bundle_has_no_vault(lab, run_export):
    """红线 3：redact 模式不应带保险箱；占位符命名稳定且不撞名。"""
    out, manifest = run_export("redact")
    with zipfile.ZipFile(out) as z:
        assert not any(n.startswith("vault/") for n in z.namelist())

    refs = [s for item in manifest.items for s in item.secrets]
    assert refs, "fixture 里明明植入了密钥，manifest 却没有任何记录"

    by_value: dict[str, set[str]] = {}
    by_name: dict[str, set[str]] = {}
    for s in refs:
        by_value.setdefault(s.value_sha256_prefix, set()).add(s.placeholder)
        by_name.setdefault(s.env_var, set()).add(s.value_sha256_prefix)
    assert all(len(v) == 1 for v in by_value.values()), "同一明文出现了多个占位符"
    assert all(len(v) == 1 for v in by_name.values()), "不同明文共用了同一变量名"


def test_vault_roundtrip_and_rejections(lab, run_export):
    """红线 2：vault 可用正确口令还原；错误口令与篡改密文都必须被拒绝。"""
    import base64

    out, _ = run_export("vault", password="correct-horse-battery")
    with zipfile.ZipFile(out) as z:
        assert "vault/secrets.enc" in z.namelist()
        vault = json.loads(z.read("vault/secrets.enc"))
    blob = _payload_blob(out)
    for name, value in lab.planted.items():
        assert value.encode() not in blob, f"vault 模式下 payload 仍含明文：{name}"

    secrets = decrypt_secrets(vault, "correct-horse-battery")
    assert lab.planted["anthropic_token"] in secrets.values()
    assert lab.planted["github_token"] in secrets.values()

    with pytest.raises(VaultError):
        decrypt_secrets(vault, "wrong-passphrase")

    tampered = dict(vault)
    raw = bytearray(base64.b64decode(vault["ciphertext"]))
    raw[-1] ^= 0x01
    tampered["ciphertext"] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(VaultError):
        decrypt_secrets(tampered, "correct-horse-battery")


def test_docs_are_not_over_redacted(lab, run_export):
    """红线 4：文档里的示例值必须原样保留。"""
    out, _ = run_export("redact")
    with zipfile.ZipFile(out) as z:
        name = next(n for n in z.namelist() if "claude-code/assets/skills/demo/SKILL.md" in n)
        text = z.read(name).decode("utf-8")
    assert lab.doc_example in text


def test_no_source_machine_paths(lab, run_export):
    """红线 5：payload 里不得残留源机器的家目录与 brew 前缀。"""
    out, manifest = run_export("redact")
    home = str(lab.home)
    with zipfile.ZipFile(out) as z:
        payload = {n: z.read(n) for n in z.namelist() if n.startswith("payload/")}

    stale = [n for n, data in payload.items() if home.encode() in data]
    assert not stale, f"残留源家目录路径：{stale}"
    assert any(b"${HOME}" in data for data in payload.values()), "占位符化没有生效"
    assert manifest.source.home == home

    if manifest.source.brew_prefix:
        prefix = manifest.source.brew_prefix.encode()
        stale_brew = [n for n, data in payload.items() if prefix in data]
        assert not stale_brew, f"残留 brew 前缀：{stale_brew}"


def test_manual_and_excluded_entries_never_packaged(lab, run_export):
    """红线 6：私钥、登录凭据、超限文件、被 exclude 的目录都不入包，且必须留痕。"""
    out, manifest = run_export("redact")
    with zipfile.ZipFile(out) as z:
        names = z.namelist()

    forbidden = ["auth.json", "id_rsa", "team-keys", "live-state.json",
                 ".credentials.yaml", "should-not-export", "big.bin"]
    for name in names:
        for token in forbidden:
            assert token not in name, f"{token} 不应出现在 bundle 中（{name}）"

    skipped = " ".join(s.id for s in manifest.skipped)
    assert "codex-cli/auth" in skipped
    assert "ssh/private-keys" in skipped
    assert "agents/team-keys" in skipped
    assert "big.bin" in skipped


def test_secret_guard_blocks_leaked_file(tmp_path):
    """红线 7：提交前闸门对含密钥的文件返回非 0。"""
    bad = tmp_path / "leak.py"
    bad.write_text('TOKEN = "sk-ant-api03-FAKE0123456789abcdefghijklmnop"\n', encoding="utf-8")
    proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "secret_guard.py"), str(bad)],
                          capture_output=True, text=True)
    assert proc.returncode == 1
    assert "密钥" in proc.stderr

    good = tmp_path / "ok.py"
    good.write_text("x = 1\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "secret_guard.py"), str(good)],
                          capture_output=True, text=True)
    assert proc.returncode == 0


def test_export_is_read_only(lab, run_export):
    """红线 8：导出过程不得修改源 HOME 的任何文件。"""
    before = snapshot(lab.home)
    run_export("redact")
    assert snapshot(lab.home) == before


def test_guard_exemption_requires_marker_and_location():
    """闸门豁免必须是「tests/ 或 scripts/ 下的文件」且「带显式标记行」。"""
    from secret_guard import ALLOW_MARKER, is_exempt

    assert is_exempt("tests/test_x.py", f"# {ALLOW_MARKER}\n")
    assert is_exempt("scripts/make_fixture_home.py", f"# {ALLOW_MARKER}\n")
    assert not is_exempt("tests/test_x.py", "# 没有标记\n")
    assert not is_exempt("src/ai_porter/core/secrets.py", f"# {ALLOW_MARKER}\n")
    assert not is_exempt("/tmp/whatever.py", f"# {ALLOW_MARKER}\n")


# --------------------------------------------------------------------------- #
# Phase 2 红线：Zip Slip、plan 绝对只读、报告零明文
# --------------------------------------------------------------------------- #


def _evil_bundle(path: Path, name: str, data: bytes, symlink: bool = False) -> Path:
    with zipfile.ZipFile(path, "w") as z:
        info = zipfile.ZipInfo(name)
        if symlink:
            info.external_attr = 0o120777 << 16
        z.writestr(info, data)
    return path


@pytest.mark.parametrize("name,data,symlink", [
    ("/etc/passwd", b"x", False),
    ("payload/../../evil.txt", b"x", False),
    ("payload/link", b"/etc/passwd", True),
])
def test_cli_plan_rejects_zip_slip_bundle(tmp_path, name, data, symlink):
    """红线 9：plan/import 读取 .aip 时必须拒绝 Zip Slip 恶意成员，且不写任何文件。"""
    from typer.testing import CliRunner

    from ai_porter.cli import app

    evil = _evil_bundle(tmp_path / "evil.aip", name, data, symlink)
    target = tmp_path / "target"
    target.mkdir()
    result = CliRunner().invoke(app, ["plan", str(evil), "--home", str(target)])
    assert result.exit_code == 1
    assert list(target.iterdir()) == []


def test_cli_plan_is_read_only(lab, run_export, tmp_path):
    """红线 10：plan 不得产生任何磁盘写入（包括不创建 ~/.ai-porter/backups/）。"""
    from typer.testing import CliRunner

    from ai_porter.cli import app

    out, _ = run_export("redact")
    target = tmp_path / "target"
    target.mkdir()
    before_source, before_target = snapshot(lab.home), snapshot(target)

    result = CliRunner().invoke(app, ["plan", str(out), "--home", str(target), "--diff"])
    assert result.exit_code == 0
    assert snapshot(lab.home) == before_source
    assert snapshot(target) == before_target
    assert not (target / ".ai-porter").exists()


def test_cli_plan_diff_has_no_plaintext_secrets(lab, run_export, tmp_path):
    """红线 11：plan --diff 的终端输出里不得出现解密后的明文密钥。"""
    from typer.testing import CliRunner

    from ai_porter.cli import app

    out, _ = run_export("vault", password="correct-horse-battery")
    (tmp_path / "target").mkdir()
    result = CliRunner().invoke(app, ["plan", str(out), "--home", str(tmp_path / "target"),
                                      "--diff", "--password", "correct-horse-battery"])
    assert result.exit_code == 0
    for name, value in lab.planted.items():
        assert value not in result.output, f"plan 输出泄露明文：{name}"
