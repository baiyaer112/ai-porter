"""bundle 校验：结构完整性 + 明文残留自检。

这是导出后的「安全闸门」：任何一处明文密钥或源机器路径残留都算失败。
"""
from __future__ import annotations

import hashlib
import json
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from ai_porter.core.crypto import VaultError, decrypt_secrets
from ai_porter.core.models import Manifest
from ai_porter.core.secrets import BUILTIN_PATTERNS, is_placeholder

STRONG_PATTERNS = [(kind, pat) for kind, pat, conf in BUILTIN_PATTERNS if conf == "high"]


@dataclass
class VerifyReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    info: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.errors


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _text(data: bytes) -> str | None:
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def verify_bundle(path: Path, password: str | None = None) -> VerifyReport:
    rep = VerifyReport()
    if not path.is_file():
        rep.errors.append(f"文件不存在：{path}")
        return rep
    try:
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        rep.errors.append(f"不是有效的 zip：{exc}")
        return rep

    with z:
        bad = z.testzip()
        if bad:
            rep.errors.append(f"zip 损坏：{bad}")
        names = set(z.namelist())
        if "manifest.json" not in names:
            rep.errors.append("缺少 manifest.json")
            return rep
        try:
            manifest = Manifest.model_validate_json(z.read("manifest.json"))
        except Exception as exc:  # noqa: BLE001
            rep.errors.append(f"manifest.json 解析失败：{exc}")
            return rep

        # 1) 条目完整性与 sha256
        payload_hashes: dict[str, str] = {}
        for item in manifest.items:
            if item.bundle_path not in names:
                rep.errors.append(f"缺少 payload：{item.bundle_path}")
                continue
            digest = _sha256(z.read(item.bundle_path))
            payload_hashes[item.bundle_path] = digest
            if digest != item.sha256:
                rep.errors.append(f"sha256 不匹配：{item.bundle_path}")

        # 2) 汇总校验值
        merkle = _sha256("\n".join(f"{p}:{h}" for p, h in sorted(payload_hashes.items())).encode())
        if manifest.integrity.get("payload_merkle_sha256") != merkle:
            rep.errors.append("payload_merkle_sha256 不匹配")

        # 3) 模式与保险箱
        has_vault = "vault/secrets.enc" in names
        if manifest.mode == "vault" and not has_vault:
            rep.errors.append("vault 模式但缺少 vault/secrets.enc")
        if manifest.mode == "redact" and has_vault:
            rep.errors.append("redact 模式不应包含 vault/secrets.enc")
        if has_vault and password:
            try:
                secrets = decrypt_secrets(json.loads(z.read("vault/secrets.enc")), password)
                rep.info["vault_keys"] = len(secrets)
            except (VaultError, ValueError, KeyError) as exc:
                rep.errors.append(f"保险箱解密失败：{exc}")
        elif has_vault:
            rep.warnings.append("未提供口令，保险箱内容未验证（加 --password 可验证）")

        # 4) 明文密钥残留（payload + manifest）
        for name in sorted(names):
            if not (name.startswith("payload/") or name == "manifest.json"):
                continue
            text = _text(z.read(name))
            if text is None:
                continue
            for kind, pat in STRONG_PATTERNS:
                hit = next((m.group(0) for m in pat.finditer(text) if not is_placeholder(m.group(0))), None)
                if hit:
                    rep.errors.append(f"检测到明文密钥残留：{name}（{kind}）")
                    break

        # 5) 源机器路径残留
        needles = [("家目录", manifest.source.home)]
        if manifest.source.brew_prefix:
            needles.append(("brew 前缀", manifest.source.brew_prefix))
        for label, needle in needles:
            for name in sorted(names):
                if name.startswith("payload/") and needle.encode() in z.read(name):
                    rep.errors.append(f"payload 残留源机器{label}路径：{name}")

        rep.info.update(
            mode=manifest.mode,
            items=len(manifest.items),
            bytes=manifest.stats.bytes,
            secrets=manifest.stats.secret_count,
            skipped=len(manifest.skipped),
            adapters=manifest.stats.adapters_hit,
        )
    return rep
