"""导出：路径标准化 + 脱敏/加密 + 打包 .aip。

处理顺序固定为「先脱敏、再做路径变换」，避免变换记录里残留明文密钥。
结构化处理仅用于 JSON/JSONC；TOML/YAML/文本走逐行文本处理，以保留原有格式与注释。
"""
from __future__ import annotations

import hashlib
import json
import os
import platform as pyplatform
import socket
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from ai_porter import __version__
from ai_porter.core.crypto import encrypt_secrets
from ai_porter.core.jsonc import loads_jsonc
from ai_porter.core.jsonpath import select
from ai_porter.core.models import (
    Adapter, CryptoInfo, Entry, Manifest, ManifestAdapter, ManifestItem, RuntimeRecord,
    SecretRef, ShellSource, SkippedRecord, SourceInfo, Stats, TransformRecord,
)
from ai_porter.core.paths import PathContext, normalize, normalize_executable, normalize_text
from ai_porter.core.scanner import ScanResult
from ai_porter.core.secrets import NameRegistry, SecretScanner, apply_structured, apply_text

MAX_SKIPPED_PER_ENTRY = 50
OS_NAME = {"mac": "macos", "windows": "windows", "wsl": "linux"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _transform(kind: str, value: str, ctx: PathContext) -> str:
    if kind == "path":
        return normalize(value, ctx)
    if kind == "executable":
        return normalize_executable(value, ctx)
    return value   # env / url 不做路径转换


def _normalize_doc_paths(doc, ctx: PathContext) -> int:
    """对文档内所有字符串做路径占位符化，返回改写次数。

    只改写本机 HOME / APP_SUPPORT / XDG_CONFIG / BREW_PREFIX 前缀与 `~/`，
    URL、正则等不受影响。
    """
    count = 0

    def walk(node) -> None:
        nonlocal count
        if isinstance(node, dict):
            for k in list(node.keys()):
                v = node[k]
                new_key = normalize_text(k, ctx) if isinstance(k, str) else k
                if new_key != k:          # 键本身是绝对路径（如 projects 下的旧机器路径）
                    node[new_key] = node.pop(k)
                    count += 1
                    k = new_key
                if isinstance(v, str):
                    new = normalize_text(v, ctx)
                    if new != v:
                        node[k] = new
                        count += 1
                else:
                    walk(v)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                if isinstance(v, str):
                    new = normalize_text(v, ctx)
                    if new != v:
                        node[i] = new
                        count += 1
                else:
                    walk(v)

    walk(doc)
    return count


DOC_SUFFIXES = {".md", ".markdown", ".txt", ".rst", ".adoc", ".org"}


def _process(entry: Entry, text: str, ctx: PathContext,
             names: NameRegistry, vault: dict[str, str] | None, rel: str = "",
             ) -> tuple[str, list[SecretRef], list[TransformRecord]]:
    scanner = SecretScanner(entry.secrets)
    allow_heuristic = Path(rel).suffix.lower() not in DOC_SUFFIXES
    transforms: list[TransformRecord] = []
    doc = None
    if entry.format in ("json", "jsonc"):
        try:
            doc = loads_jsonc(text)
        except json.JSONDecodeError:
            doc = None

    if doc is not None:
        refs = apply_structured(doc, scanner.scan_structured(doc), names, vault)
        for rule in entry.transforms:
            for node in select(doc, rule.path):
                if not isinstance(node.value, str) or node.parent is None:
                    continue
                new = _transform(rule.kind, node.value, ctx)
                if new != node.value:
                    transforms.append(TransformRecord(pointer=node.pointer, kind=rule.kind,
                                                     **{"from": node.value, "to": new}))
                    node.parent[node.key] = new
        changed = _normalize_doc_paths(doc, ctx)
        if changed:
            transforms.append(TransformRecord(pointer="$", kind="path",
                                              **{"from": f"{changed} 处本机绝对路径", "to": "<占位符化>"}))
        return json.dumps(doc, ensure_ascii=False, indent=2) + "\n", refs, transforms

    out, refs = apply_text(text, scanner.scan_text(text, allow_heuristic), names, vault)
    new_text = normalize_text(out, ctx)
    if new_text != out:
        transforms.append(TransformRecord(pointer="$", kind="path",
                                          **{"from": "<整文件>", "to": "<路径占位符化>"}))
    return new_text, refs, transforms


def _compat_dict(adapter: Adapter) -> dict[str, str]:
    c = adapter.compat
    return {"mac": c.mac, "windows": c.windows, "wsl": c.wsl, "notes": c.notes}


def _advice(adapter: Adapter, entry: Entry) -> str:
    parts = [entry.notes] if entry.notes else []
    parts += adapter.compat.manual_steps
    return "；".join(p for p in parts if p)


def _source_info(ctx: PathContext) -> SourceInfo:
    return SourceInfo(
        os=OS_NAME.get(ctx.platform, ctx.platform),
        os_version=pyplatform.release(),
        arch=pyplatform.machine(),
        hostname_sha256=hashlib.sha256(socket.gethostname().encode()).hexdigest()[:16],
        user=ctx.user,
        home=str(ctx.home),
        shell=os.environ.get("SHELL", ""),
        brew_prefix=str(ctx.brew_prefix) if ctx.brew_prefix else None,
    )


def _manual_md(manifest: Manifest, adapters: list[Adapter]) -> str:
    lines = [
        "# ai-porter 迁移说明（导出侧预生成）",
        "",
        f"- 生成时间：{manifest.created_at}",
        f"- 源系统：{manifest.source.os} {manifest.source.os_version} / {manifest.source.arch}",
        f"- 模式：{manifest.mode}"
        + ("（密钥已加密进 vault/secrets.enc）" if manifest.mode == "vault" else "（密钥已丢弃，仅留占位符）"),
        f"- 条目 {manifest.stats.items} 个，密钥占位符 {manifest.stats.secret_count} 处",
        "",
        "## ⏭️ 已跳过 / 需手动处理",
        "",
    ]
    if manifest.skipped:
        for s in manifest.skipped:
            lines.append(f"- `{s.id}` — {s.reason}" + (f"；建议：{s.advice}" if s.advice else ""))
    else:
        lines.append("- 无")
    lines += ["", "## ⚠️ 跨平台注意事项", ""]
    for a in adapters:
        if a.compat.windows != "full" or a.compat.wsl != "full":
            lines.append(f"### {a.name}（mac={a.compat.mac} / windows={a.compat.windows} / wsl={a.compat.wsl}）")
            if a.compat.notes:
                lines.append(f"- {a.compat.notes}")
            for step in a.compat.manual_steps:
                lines.append(f"- 手动步骤：{step}")
            lines.append("")
    lines += [
        "## 🔐 密钥",
        "",
        f"- 共 {manifest.stats.secret_count} 处密钥被替换为 `{{{{ENV_VAR}}}}` 占位符。",
        "- redact 模式：bundle 内不含任何明文密钥，可安全入库；导入后需自行补齐环境变量。",
        "- vault 模式：导入时输入口令即可自动回填。",
        "",
    ]
    return "\n".join(lines)


def export(result: ScanResult, ctx: PathContext, out: Path, mode: str,
           password: str | None) -> Manifest:
    if mode not in ("redact", "vault"):
        raise ValueError("mode 只能是 redact 或 vault")
    if mode == "vault" and not password:
        raise ValueError("vault 模式需要口令")

    names = NameRegistry()
    vault: dict[str, str] | None = {} if mode == "vault" else None
    payload: dict[str, bytes] = {}
    items: list[ManifestItem] = []
    runtime: list[RuntimeRecord] = []
    skipped: list[SkippedRecord] = []
    hit_adapters: set[str] = set()
    secret_count = 0

    for se in result.entries:
        adapter, entry = se.adapter, se.entry
        base = f"{adapter.id}/{entry.id}"
        if entry.merge == "manual":
            if se.payload_count:
                skipped.append(SkippedRecord(
                    id=base, reason=f"merge=manual，{se.payload_count} 个文件未打包",
                    advice=_advice(adapter, entry)))
            continue

        for sf in se.files:
            try:
                raw = sf.path.read_bytes()
            except OSError:
                skipped.append(SkippedRecord(id=f"{base}/{sf.rel}", reason="无法读取"))
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                skipped.append(SkippedRecord(id=f"{base}/{sf.rel}", reason="二进制文件，已跳过"))
                continue
            data_text, refs, transforms = _process(entry, text, ctx, names, vault, sf.rel)
            data = data_text.encode("utf-8")
            bundle_path = f"payload/{adapter.id}/{entry.id}/{sf.rel}"
            payload[bundle_path] = data
            secret_count += len(refs)
            items.append(ManifestItem(
                id=f"{base}/{sf.rel}", adapter=adapter.id, category=adapter.category,
                kind=entry.kind, format=entry.format, merge=entry.merge,
                source_path=normalize(str(sf.path), ctx), bundle_path=bundle_path,
                source_template=sf.template, target_rel=sf.logical or sf.rel,
                size=len(data), mode=oct(sf.mode),
                mtime=datetime.fromtimestamp(sf.mtime, timezone.utc).isoformat(),
                sha256=sha256_bytes(data), source_sha256=sha256_bytes(raw),
                sensitive=entry.sensitive or adapter.sensitive,
                secrets=refs, transforms=transforms, compat=_compat_dict(adapter),
                notes=entry.notes))
            hit_adapters.add(adapter.id)

        for syn in se.synthetic:
            data_text, refs, transforms = _process(entry, syn.text, ctx, names, vault, syn.rel)
            data = data_text.encode("utf-8")
            bundle_path = f"payload/{adapter.id}/{entry.id}/{syn.rel}"
            payload[bundle_path] = data
            secret_count += len(refs)
            items.append(ManifestItem(
                id=f"{base}/{syn.rel}", adapter=adapter.id, category=adapter.category,
                kind=entry.kind, format=entry.format, merge=entry.merge,
                source_path=normalize(syn.source, ctx) if syn.source else base,
                bundle_path=bundle_path, size=len(data), mode="0644",
                source_template=syn.template, target_rel=syn.logical or syn.rel,
                mtime=datetime.now(timezone.utc).isoformat(),
                sha256=sha256_bytes(data), source_sha256=sha256_bytes(syn.text.encode("utf-8")),
                sensitive=entry.sensitive or adapter.sensitive,
                secrets=refs, transforms=transforms, compat=_compat_dict(adapter),
                shell_sources=[ShellSource(**s) for s in syn.shell_sources],
                notes=entry.notes))
            hit_adapters.add(adapter.id)
            if entry.kind == "command":
                runtime.append(RuntimeRecord(
                    ecosystem=adapter.id, kind=entry.id,
                    count=len([ln for ln in syn.text.splitlines() if ln.strip()]),
                    bundle_path=bundle_path, sha256=sha256_bytes(data)))

        for rel, reason in se.skipped[:MAX_SKIPPED_PER_ENTRY]:
            skipped.append(SkippedRecord(id=f"{base}/{rel}", reason=reason))
        if len(se.skipped) > MAX_SKIPPED_PER_ENTRY:
            skipped.append(SkippedRecord(
                id=f"{base}/…", reason=f"另有 {len(se.skipped) - MAX_SKIPPED_PER_ENTRY} 项被跳过"))

    adapters_meta = [
        ManifestAdapter(id=a.id, version=a.schema_version, category=a.category,
                        compat=_compat_dict(a),
                        status="exported" if a.id in hit_adapters else "empty")
        for a in result.adapters
    ]

    crypto_info: CryptoInfo | None = None
    vault_blob: dict | None = None
    if vault is not None and vault:
        vault_blob = encrypt_secrets(vault, password or "")
        crypto_info = CryptoInfo(kdf=vault_blob["kdf"], kdf_iterations=vault_blob["iterations"],
                                 salt=vault_blob["salt"], cipher=vault_blob["cipher"],
                                 nonce=vault_blob["nonce"], vault_file="vault/secrets.enc")

    merkle = sha256_bytes("\n".join(f"{p}:{sha256_bytes(d)}" for p, d in sorted(payload.items())).encode())
    manifest = Manifest(
        bundle_id=str(uuid.uuid4()),
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        tool={"name": "ai-porter", "version": __version__},
        source=_source_info(ctx),
        mode=mode,
        crypto=crypto_info,
        adapters=adapters_meta,
        items=items,
        runtime=runtime,
        skipped=skipped,
        stats=Stats(items=len(items), bytes=sum(len(d) for d in payload.values()),
                    secret_count=secret_count, adapters_hit=len(hit_adapters)),
        integrity={"payload_merkle_sha256": merkle},
    )

    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", manifest.model_dump_json(indent=2, by_alias=True))
        for path, data in sorted(payload.items()):
            z.writestr(path, data)
        if vault_blob:
            z.writestr("vault/secrets.enc", json.dumps(vault_blob, indent=2))
        z.writestr("MIGRATION_MANUAL.md", _manual_md(manifest, result.adapters))
    return manifest
