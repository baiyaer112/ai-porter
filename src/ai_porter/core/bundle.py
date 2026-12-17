"""安全读取 .aip：Zip Slip 防护 + 只读内存访问（绝不解压到磁盘）。"""
from __future__ import annotations

import json
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path

from ai_porter.core.models import Manifest, ManifestItem

ALLOWED_TOP = {"manifest.json", "MIGRATION_MANUAL.md"}
ALLOWED_PREFIXES = ("payload/", "vault/")


class BundleError(Exception):
    """bundle 不可用（损坏、含恶意成员、缺文件等）。"""


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK(info.external_attr >> 16)


def validate_members(infos: list[zipfile.ZipInfo]) -> list[str]:
    """Zip Slip 防护：拒绝绝对路径、.. 穿越、软链接、重复成员与非白名单路径。"""
    errors: list[str] = []
    seen: set[str] = set()
    for info in infos:
        name = info.filename
        if info.is_dir():
            continue
        if name in seen:
            errors.append(f"重复成员：{name}")
            continue
        seen.add(name)
        normalized = name.replace("\\", "/")
        if normalized.startswith("/") or (len(normalized) > 1 and normalized[1] == ":"):
            errors.append(f"绝对路径成员：{name}")
        elif ".." in normalized.split("/"):
            errors.append(f"路径穿越成员：{name}")
        elif _is_symlink(info):
            errors.append(f"软链接成员：{name}")
        elif name not in ALLOWED_TOP and not name.startswith(ALLOWED_PREFIXES):
            errors.append(f"非白名单成员：{name}")
    return errors


@dataclass
class Bundle:
    path: Path
    manifest: Manifest
    _zf: zipfile.ZipFile

    @classmethod
    def open(cls, path: Path) -> "Bundle":
        if not path.is_file():
            raise BundleError(f"文件不存在：{path}")
        try:
            zf = zipfile.ZipFile(path)
        except zipfile.BadZipFile as exc:
            raise BundleError(f"不是有效的 zip：{exc}") from exc

        errors = validate_members(zf.infolist())
        if errors:
            zf.close()
            raise BundleError("包内成员校验失败：\n  - " + "\n  - ".join(errors))
        try:
            manifest = Manifest.model_validate_json(zf.read("manifest.json"))
        except KeyError as exc:
            zf.close()
            raise BundleError("缺少 manifest.json") from exc
        except Exception as exc:  # noqa: BLE001
            zf.close()
            raise BundleError(f"manifest.json 解析失败：{exc}") from exc

        names = set(zf.namelist())
        missing = [i.bundle_path for i in manifest.items if i.bundle_path not in names]
        if missing:
            zf.close()
            raise BundleError(f"缺少 payload（{len(missing)} 个），例如：{missing[0]}")
        return cls(path=path, manifest=manifest, _zf=zf)

    # -- 只读访问 --------------------------------------------------------- #
    def names(self) -> set[str]:
        return set(self._zf.namelist())

    def has(self, name: str) -> bool:
        return name in self._zf.namelist()

    def read(self, name: str) -> bytes:
        try:
            return self._zf.read(name)
        except KeyError as exc:
            raise BundleError(f"包内不存在：{name}") from exc

    def payload_text(self, item: ManifestItem) -> str:
        try:
            return self.read(item.bundle_path).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BundleError(f"payload 不是 UTF-8 文本：{item.bundle_path}") from exc

    def vault_blob(self) -> dict | None:
        if not self.has("vault/secrets.enc"):
            return None
        try:
            return json.loads(self.read("vault/secrets.enc"))
        except json.JSONDecodeError as exc:
            raise BundleError(f"vault/secrets.enc 解析失败：{exc}") from exc

    def close(self) -> None:
        self._zf.close()

    def __enter__(self) -> "Bundle":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
