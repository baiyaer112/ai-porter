"""Adapter 与 manifest 的 Schema 定义（pydantic 校验）。"""
from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

CompatLevel = Literal["full", "partial", "manual", "none"]
Category = Literal["agent", "mcp", "gateway", "runtime"]
EntryKind = Literal["file", "dir", "glob", "shell_block", "command"]
FileFormat = Literal["json", "jsonc", "toml", "yaml", "ini", "text", "plist"]
MergeMode = Literal["deep", "keys", "replace", "skip-if-exists", "block", "manual"]
Sensitivity = Literal["none", "low", "medium", "high"]
SecretKind = Literal["literal", "env_value", "regex"]
TransformKind = Literal["path", "executable", "env", "url", "mcp_command_spec"]

ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


# --------------------------------------------------------------------------- #
# Adapter
# --------------------------------------------------------------------------- #


class Compat(BaseModel):
    mac: CompatLevel
    windows: CompatLevel
    wsl: CompatLevel = "manual"
    notes: str = ""
    manual_steps: list[str] = Field(default_factory=list)


class Detect(BaseModel):
    mac: list[str] = Field(default_factory=list)
    windows: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)


class SecretRule(BaseModel):
    path: str
    kind: SecretKind = "env_value"
    pattern: str | None = None
    name: str | None = None

    @model_validator(mode="after")
    def _regex_needs_pattern(self) -> "SecretRule":
        if self.kind == "regex" and not self.pattern:
            raise ValueError("secrets[].kind=regex 必须提供 pattern")
        return self


class TransformRule(BaseModel):
    path: str
    kind: TransformKind


class CommandSpec(BaseModel):
    list: list[str]
    restore: list[str] = Field(default_factory=list)


class Entry(BaseModel):
    id: str
    kind: EntryKind
    mac: list[str] = Field(default_factory=list)
    windows: list[str] = Field(default_factory=list)
    wsl: list[str] = Field(default_factory=list)
    format: FileFormat = "text"
    merge: MergeMode = "deep"
    sensitive: Sensitivity | None = None
    include: list[str] = Field(default_factory=lambda: ["**/*"])
    exclude: list[str] = Field(default_factory=list)
    max_file_size: int = 1_048_576
    secrets: list[SecretRule] = Field(default_factory=list)
    transforms: list[TransformRule] = Field(default_factory=list)
    markers: list[str] = Field(default_factory=list)
    match: str | None = None
    command: CommandSpec | None = None
    notes: str = ""

    @field_validator("id")
    @classmethod
    def _check_id(cls, v: str) -> str:
        if not ID_RE.match(v):
            raise ValueError(f"entry.id 不合法: {v!r}")
        return v


class Adapter(BaseModel):
    schema_version: int = 1
    id: str
    name: str
    vendor: str = ""
    category: Category
    description: str = ""
    enabled: bool = True
    priority: int = 50
    compat: Compat
    detect: Detect = Field(default_factory=Detect)
    sensitive: Sensitivity = "medium"
    entries: list[Entry]

    @field_validator("id")
    @classmethod
    def _check_id(cls, v: str) -> str:
        if not ID_RE.match(v):
            raise ValueError(f"adapter.id 不合法: {v!r}")
        return v

    @field_validator("entries")
    @classmethod
    def _unique_entries(cls, v: list[Entry]) -> list[Entry]:
        ids = [e.id for e in v]
        if len(ids) != len(set(ids)):
            raise ValueError("entry.id 在同一 adapter 内必须唯一")
        return v

    def paths_for(self, platform: str) -> list[str]:
        return getattr(self.detect, platform, []) if platform in ("mac", "windows") else []

    def templates_for(self, entry: Entry, platform: str) -> list[str]:
        return getattr(entry, platform, [])


# --------------------------------------------------------------------------- #
# Manifest
# --------------------------------------------------------------------------- #


class SecretRef(BaseModel):
    pointer: str
    env_var: str
    placeholder: str
    value_sha256_prefix: str
    vault_ref: str | None = None


class TransformRecord(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    pointer: str
    kind: str
    from_: str = Field(alias="from")
    to: str


class ShellSource(BaseModel):
    file: str
    start_line: int
    end_line: int
    in_block: bool = False


class ManifestItem(BaseModel):
    id: str
    adapter: str
    category: Category
    kind: EntryKind
    format: FileFormat
    merge: MergeMode
    source_path: str
    source_template: str = ""      # 产出该文件的源路径模板（根），导入侧用于匹配目标模板
    target_rel: str = ""           # 逻辑相对路径（不含去重哈希后缀）
    bundle_path: str
    size: int
    mode: str
    mtime: str
    sha256: str
    source_sha256: str = ""
    sensitive: Sensitivity
    secrets: list[SecretRef] = Field(default_factory=list)
    transforms: list[TransformRecord] = Field(default_factory=list)
    compat: dict[str, str] = Field(default_factory=dict)
    shell_sources: list[ShellSource] = Field(default_factory=list)
    notes: str = ""


class ManifestAdapter(BaseModel):
    id: str
    version: int
    category: Category
    compat: dict[str, str]
    status: Literal["exported", "empty", "skipped"]


class CryptoInfo(BaseModel):
    kdf: str
    kdf_iterations: int
    salt: str
    cipher: str
    nonce: str
    vault_file: str


class SourceInfo(BaseModel):
    os: str
    os_version: str
    arch: str
    hostname_sha256: str
    user: str
    home: str
    shell: str
    brew_prefix: str | None = None


class RuntimeRecord(BaseModel):
    ecosystem: str
    kind: str
    count: int
    bundle_path: str
    sha256: str


class SkippedRecord(BaseModel):
    id: str
    reason: str
    advice: str = ""


class Stats(BaseModel):
    items: int
    bytes: int
    secret_count: int
    adapters_hit: int


class Manifest(BaseModel):
    schema_version: str = "1.0"
    bundle_id: str
    created_at: str
    tool: dict[str, str]
    source: SourceInfo
    mode: Literal["redact", "vault"]
    crypto: CryptoInfo | None = None
    adapters: list[ManifestAdapter] = Field(default_factory=list)
    items: list[ManifestItem] = Field(default_factory=list)
    runtime: list[RuntimeRecord] = Field(default_factory=list)
    skipped: list[SkippedRecord] = Field(default_factory=list)
    stats: Stats
    integrity: dict[str, str] = Field(default_factory=dict)


# --------------------------------------------------------------------------- #
# 导入计划（plan）与回滚清单（rollback）
# --------------------------------------------------------------------------- #

ActionKind = Literal["CREATE", "MERGE", "REPLACE", "SKIP", "MANUAL"]


class PlanAction(BaseModel):
    item_id: str
    adapter: str
    entry: str
    category: Category
    kind: EntryKind
    format: FileFormat
    merge: MergeMode
    action: ActionKind
    reason: str = ""
    source_path: str
    target_path: str | None = None
    target_exists: bool = False
    warnings: list[str] = Field(default_factory=list)
    conversions: list[TransformRecord] = Field(default_factory=list)
    missing_secrets: list[str] = Field(default_factory=list)
    missing_commands: list[str] = Field(default_factory=list)
    diff: str | None = None


class PlanResult(BaseModel):
    bundle_id: str
    mode: Literal["redact", "vault"]
    source: SourceInfo
    target_platform: str
    home: str
    actions: list[PlanAction] = Field(default_factory=list)
    manual_items: list[SkippedRecord] = Field(default_factory=list)
    unresolved_secrets: list[str] = Field(default_factory=list)
    missing_commands: list[str] = Field(default_factory=list)
    runtime: list[RuntimeRecord] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class RollbackEntry(BaseModel):
    action: Literal["modified", "created"]
    target_path: str
    backup_rel_path: str | None = None
    original_sha256: str | None = None
    new_sha256: str | None = None
    original_mode: str | None = None


class RuntimeApplyRecord(BaseModel):
    ecosystem: str
    kind: str
    command: str
    returncode: int
    applied: bool = True


class RollbackManifest(BaseModel):
    version: int = 1
    backup_id: str
    created_at: str
    bundle_id: str
    bundle_path: str
    target_platform: str
    home: str
    entries: list[RollbackEntry] = Field(default_factory=list)
    created_dirs: list[str] = Field(default_factory=list)   # 回滚时逆序清理
    runtime: list[RuntimeApplyRecord] = Field(default_factory=list)
    notes: str = ""
