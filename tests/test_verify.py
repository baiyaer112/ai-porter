"""verify 子命令与 --home 覆盖的行为测试。"""
# ai-porter-secret-guard: allow-fixture
from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

from typer.testing import CliRunner

from ai_porter.cli import app
from ai_porter.core.paths import build_context
from ai_porter.core.verifier import verify_bundle


def _repack(src: Path, dst: Path, mutate, fix_hashes: bool) -> None:
    """重打包 bundle；fix_hashes=True 时同步更新 sha256 与汇总值。"""
    with zipfile.ZipFile(src) as z:
        items = {n: z.read(n) for n in z.namelist()}
    mutate(items)
    if fix_hashes:
        manifest = json.loads(items["manifest.json"])
        for it in manifest["items"]:
            data = items[it["bundle_path"]]
            it["sha256"] = hashlib.sha256(data).hexdigest()
            it["size"] = len(data)
        merkle = hashlib.sha256("\n".join(
            f"{p}:{hashlib.sha256(d).hexdigest()}"
            for p, d in sorted((k, v) for k, v in items.items() if k.startswith("payload/"))
        ).encode()).hexdigest()
        manifest["integrity"]["payload_merkle_sha256"] = merkle
        items["manifest.json"] = json.dumps(manifest, ensure_ascii=False, indent=2).encode()
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in items.items():
            z.writestr(name, data)


def test_verify_passes_clean_bundle(lab, run_export):
    out, _ = run_export("redact")
    report = verify_bundle(out)
    assert report.ok, report.errors
    assert report.info["mode"] == "redact"
    assert report.info["secrets"] > 0


def test_verify_detects_tampered_payload(lab, run_export, tmp_path):
    out, _ = run_export("redact")
    target = next(n for n in zipfile.ZipFile(out).namelist() if n.endswith("settings.json"))
    tampered = tmp_path / "tampered.aip"

    def mutate(items: dict[str, bytes]) -> None:
        items[target] = items[target] + b"\n"

    _repack(out, tampered, mutate, fix_hashes=False)
    report = verify_bundle(tampered)
    assert not report.ok
    assert any("sha256" in e for e in report.errors)


def test_verify_detects_injected_plaintext_secret(lab, run_export, tmp_path):
    out, _ = run_export("redact")
    target = next(n for n in zipfile.ZipFile(out).namelist() if n.endswith("settings.json"))
    injected = tmp_path / "injected.aip"

    def mutate(items: dict[str, bytes]) -> None:
        items[target] = items[target] + b"\n# sk-ant-api03-LEAK0123456789abcdefghijklmnop\n"

    _repack(out, injected, mutate, fix_hashes=True)
    report = verify_bundle(injected)
    assert not report.ok
    assert any("明文密钥残留" in e for e in report.errors)


def test_verify_rejects_missing_vault(lab, run_export, tmp_path):
    out, _ = run_export("vault", password="correct-horse-battery")
    stripped = tmp_path / "no-vault.aip"

    def mutate(items: dict[str, bytes]) -> None:
        items.pop("vault/secrets.enc", None)

    _repack(out, stripped, mutate, fix_hashes=True)
    report = verify_bundle(stripped)
    assert not report.ok
    assert any("vault/secrets.enc" in e for e in report.errors)


def test_verify_vault_password(lab, run_export):
    out, _ = run_export("vault", password="correct-horse-battery")
    assert verify_bundle(out, "correct-horse-battery").ok
    bad = verify_bundle(out, "wrong-passphrase")
    assert not bad.ok
    assert any("保险箱解密失败" in e for e in bad.errors)


def test_cli_home_override_and_verify(lab, tmp_path):
    out = tmp_path / "cli.aip"
    runner = CliRunner()
    result = runner.invoke(app, ["export", "-o", str(out), "--home", str(lab.home),
                                 "--category", "agent", "--force"])
    assert result.exit_code == 0, result.output
    assert out.exists()

    result = runner.invoke(app, ["verify", str(out)])
    assert result.exit_code == 0, result.output


def test_env_home_override(lab, monkeypatch):
    monkeypatch.setenv("AI_PORTER_HOME", str(lab.home))
    ctx = build_context()
    assert ctx.home == lab.home
