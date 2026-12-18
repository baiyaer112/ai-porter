"""ai-porter CLI：scan / export / verify / adapters / plan / import / rollback。"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from ai_porter.core.bundle import Bundle, BundleError
from ai_porter.core.exporter import export as run_export
from ai_porter.core.importer import ImportAborted, run_import
from ai_porter.core.paths import PathContext, build_context
from ai_porter.core.planner import PlanError, compute_plan
from ai_porter.core.registry import Registry
from ai_porter.core.report import (human, render_backups, render_export, render_import,
                                   render_plan, render_rollback, render_scan)
from ai_porter.core.rollback import RollbackError, list_backups
from ai_porter.core.rollback import rollback as run_rollback
from ai_porter.core.scanner import scan as run_scan
from ai_porter.core.target import TargetContext, build_target, detect_target
from ai_porter.core.verifier import verify_bundle

app = typer.Typer(no_args_is_help=True, help="扫描、打包并无损迁移 AI 工作环境配置。")
console = Console(width=None if sys.stdout.isatty() else 160)

HOME_OPTION = typer.Option(None, "--home", help="覆盖 HOME（测试沙箱用），也可用环境变量 AI_PORTER_HOME")
CATEGORY_OPTION = typer.Option(None, "--category", "-c", help="按类别过滤：agent/mcp/gateway/runtime")
ADAPTER_OPTION = typer.Option(None, "--adapter", "-a", help="按适配器 id 过滤")
PLATFORM_OPTION = typer.Option("auto", "--platform", help="目标平台：auto|mac|windows|wsl")
ENV_FILE_OPTION = typer.Option(None, "--env-file", help="redact 模式补充密钥的 .env 文件")
PASSWORD_OPTION = typer.Option(None, "--password", help="vault 口令；优先 AI_PORTER_PASSWORD 或交互输入")
CONFLICT_OPTION = typer.Option("overwrite", "--conflict", help="deep 冲突策略：overwrite（默认）| keep-target")
ON_MISSING_OPTION = typer.Option(None, "--on-missing-secret",
                                 help="未解析密钥：warn|prompt|fail（默认：交互终端 prompt，管道 warn）")


# --------------------------------------------------------------------------- #
# 公共辅助
# --------------------------------------------------------------------------- #


def _context(home: Path | None) -> PathContext:
    return build_context(home=home)


def _target(platform: str, home: Path | None) -> TargetContext:
    return build_target(detect_target(platform), home=home)


def _registry(home: Path) -> Registry:
    registry = Registry.load(user_dir=home / ".ai-porter" / "adapters")
    for err in registry.errors:
        console.print(f"[yellow]适配器加载失败：{err}[/]")
    return registry


def _resolve_password(mode: str, password: str | None, *, confirm: bool = False) -> str | None:
    if mode != "vault":
        return None
    if password:
        console.print("[yellow]注意：--password 会留在 shell 历史里，建议改用环境变量或交互输入。[/]")
    pw = password or os.environ.get("AI_PORTER_PASSWORD")
    if not pw:
        pw = typer.prompt("保险箱口令", hide_input=True, confirmation_prompt=confirm)
    if len(pw) < 8:
        raise typer.BadParameter("口令至少 8 位")
    return pw


def _secret_prompt(name: str) -> str | None:
    value = typer.prompt(f"请输入 {name}（回车跳过）", default="", show_default=False,
                         hide_input=True)
    return value or None


def _default_on_missing() -> str:
    return "prompt" if sys.stdin.isatty() and sys.stdout.isatty() else "warn"


def _open_bundle(path: Path) -> Bundle:
    """先跑完整性与安全校验（含 Zip Slip），再打开。"""
    report = verify_bundle(path)
    if not report.ok:
        for error in report.errors:
            console.print(f"[red]校验失败：{error}[/]")
        raise typer.Exit(1)
    return Bundle.open(path)


# --------------------------------------------------------------------------- #
# Phase 1 命令
# --------------------------------------------------------------------------- #


@app.command()
def scan(
    category: list[str] = CATEGORY_OPTION,
    adapter: list[str] = ADAPTER_OPTION,
    secrets: bool = typer.Option(False, "--secrets", help="深度统计密钥命中数（较慢）"),
    files: bool = typer.Option(False, "--files", help="列出每个条目的文件"),
    home: Path = HOME_OPTION,
) -> None:
    """扫描本机 AI 资产，输出终端报告（只读）。"""
    ctx = _context(home)
    result = run_scan(_registry(ctx.home).select(category, adapter), ctx)
    render_scan(result, console, show_files=files, with_secrets=secrets)


@app.command()
def adapters(home: Path = HOME_OPTION) -> None:
    """列出已加载的适配器。"""
    registry = _registry(_context(home).home)
    table = Table(title="已加载适配器", header_style="bold cyan")
    for col in ("id", "名称", "类别", "条目数", "敏感度", "兼容 mac/win/wsl"):
        table.add_column(col)
    for a in registry.adapters:
        c = a.compat
        table.add_row(a.id, a.name, a.category, str(len(a.entries)), a.sensitive,
                      f"{c.mac}/{c.windows}/{c.wsl}")
    console.print(table)


@app.command()
def export(
    output: Path = typer.Option(..., "--output", "-o", help="输出 bundle 路径（.aip）"),
    mode: str = typer.Option("redact", "--mode", help="redact（脱敏，默认）| vault（加密保险箱）"),
    password: str = PASSWORD_OPTION,
    category: list[str] = CATEGORY_OPTION,
    adapter: list[str] = ADAPTER_OPTION,
    force: bool = typer.Option(False, "--force", help="覆盖已存在的 bundle"),
    home: Path = HOME_OPTION,
) -> None:
    """打包资产为 bundle.aip，生成 manifest.json 与 MIGRATION_MANUAL.md。"""
    if mode not in ("redact", "vault"):
        raise typer.BadParameter("mode 只能是 redact 或 vault")
    if output.exists() and not force:
        raise typer.BadParameter(f"{output} 已存在，加 --force 覆盖")
    pw = _resolve_password(mode, password, confirm=True)

    ctx = _context(home)
    result = run_scan(_registry(ctx.home).select(category, adapter), ctx)
    manifest = run_export(result, ctx, output, mode, pw)
    render_export(manifest, output, console)


@app.command()
def verify(
    bundle: Path = typer.Argument(..., help="待校验的 bundle（.aip）"),
    password: str = typer.Option(None, "--password", help="vault 模式下的口令，用于验证保险箱可解密"),
) -> None:
    """校验 bundle：结构完整性、sha256、明文密钥与源机器路径残留。"""
    report = verify_bundle(bundle, password or os.environ.get("AI_PORTER_PASSWORD"))
    table = Table(title=f"校验 {bundle.name}", header_style="bold cyan")
    table.add_column("项")
    table.add_column("值")
    for key, val in report.info.items():
        table.add_row(str(key), human(val) if key == "bytes" else str(val))
    console.print(table)
    for warn in report.warnings:
        console.print(f"[yellow]警告：{warn}[/]")
    if report.ok:
        console.print("[green]通过：未发现完整性问题或明文残留。[/]")
        return
    for err in report.errors:
        console.print(f"[red]错误：{err}[/]")
    raise typer.Exit(1)


# --------------------------------------------------------------------------- #
# Phase 2 命令
# --------------------------------------------------------------------------- #


@app.command()
def plan(
    bundle: Path = typer.Argument(..., help="待导入的 bundle（.aip）"),
    platform: str = PLATFORM_OPTION,
    env_file: Path = ENV_FILE_OPTION,
    password: str = PASSWORD_OPTION,
    diff: bool = typer.Option(False, "--diff", help="展示逐文件 unified diff（密钥已打码）"),
    category: list[str] = CATEGORY_OPTION,
    adapter: list[str] = ADAPTER_OPTION,
    conflict: str = CONFLICT_OPTION,
    on_missing_secret: str = ON_MISSING_OPTION,
    home: Path = HOME_OPTION,
) -> None:
    """Dry-Run：只读预览导入计划，不修改任何文件。"""
    if conflict not in ("overwrite", "keep-target"):
        raise typer.BadParameter("conflict 只能是 overwrite 或 keep-target")
    ctx = _target(platform, home)
    registry = _registry(ctx.home)
    on_missing = on_missing_secret or "warn"      # plan 不强制交互输入
    try:
        with _open_bundle(bundle) as b:
            pw = _resolve_password(b.manifest.mode, password)
            computed = compute_plan(
                b, registry, ctx, categories=category, adapters=adapter, password=pw,
                env_file=env_file, on_missing=on_missing,
                prompt_fn=_secret_prompt if on_missing == "prompt" else None,
                conflict=conflict, with_diff=diff)
    except (BundleError, PlanError) as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1)
    render_plan(computed.result, console, show_diff=diff)


@app.command("import")
def import_bundle(
    bundle: Path = typer.Argument(..., help="待导入的 bundle（.aip）"),
    platform: str = PLATFORM_OPTION,
    env_file: Path = ENV_FILE_OPTION,
    password: str = PASSWORD_OPTION,
    category: list[str] = CATEGORY_OPTION,
    adapter: list[str] = ADAPTER_OPTION,
    conflict: str = CONFLICT_OPTION,
    yes: bool = typer.Option(False, "--yes", "-y", help="跳过交互确认"),
    on_missing_secret: str = ON_MISSING_OPTION,
    apply_runtime: bool = typer.Option(False, "--apply-runtime", help="实际执行 runtime 恢复命令"),
    manual_out: Path = typer.Option(None, "--manual-out", help="MIGRATION_MANUAL.md 输出路径"),
    home: Path = HOME_OPTION,
) -> None:
    """执行导入：备份 → 原子写 → 回滚清单 → 目标机手册。"""
    if conflict not in ("overwrite", "keep-target"):
        raise typer.BadParameter("conflict 只能是 overwrite 或 keep-target")
    on_missing = on_missing_secret or _default_on_missing()
    if on_missing not in ("warn", "prompt", "fail"):
        raise typer.BadParameter("on-missing-secret 只能是 warn、prompt 或 fail")

    ctx = _target(platform, home)
    registry = _registry(ctx.home)
    try:
        with _open_bundle(bundle) as b:
            pw = _resolve_password(b.manifest.mode, password)
            computed = compute_plan(
                b, registry, ctx, categories=category, adapters=adapter, password=pw,
                env_file=env_file, on_missing=on_missing,
                prompt_fn=_secret_prompt if on_missing == "prompt" else None,
                conflict=conflict)
            render_plan(computed.result, console)
            if not yes and not typer.confirm("确认执行导入？"):
                console.print("[yellow]已取消，未写入任何文件。[/]")
                raise typer.Exit(0)
            result = run_import(b, computed, registry, ctx, apply_runtime=apply_runtime,
                                manual_out=manual_out, on_missing=on_missing)
    except (BundleError, PlanError, ImportAborted) as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1)
    render_import(result, console)
    if result.errors:
        raise typer.Exit(1)


@app.command()
def rollback(
    list_: bool = typer.Option(False, "--list", help="列出可回滚的备份快照"),
    backup_id: str = typer.Option(None, "--backup-id", help="指定快照（默认最近一次）"),
    yes: bool = typer.Option(False, "--yes", "-y", help="跳过交互确认"),
    force: bool = typer.Option(False, "--force", help="强制覆盖导入后被改动的文件"),
    home: Path = HOME_OPTION,
) -> None:
    """按备份快照还原到导入前状态（文件级，不卸载包）。"""
    ctx = _target("auto", home)
    backups = list_backups(ctx.home)
    if list_:
        render_backups(backups, console)
        return
    if not backups:
        console.print("[yellow]没有可回滚的备份快照。[/]")
        raise typer.Exit(1)
    chosen = next((b for b in backups if b.backup_id == backup_id), None) if backup_id else backups[0]
    if chosen is None:
        console.print(f"[red]找不到快照：{backup_id}[/]")
        raise typer.Exit(1)
    if not yes and not typer.confirm(
            f"确认回滚到 {chosen.backup_id}（覆盖/合并 {chosen.modified}，新建 {chosen.created}）？"):
        console.print("[yellow]已取消。[/]")
        raise typer.Exit(0)
    try:
        result = run_rollback(chosen.path, force=force)
    except RollbackError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(1)
    render_rollback(result, console)
    if result.errors:
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
