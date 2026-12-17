"""ai-porter CLI：scan / export / verify / adapters。"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from ai_porter.core.exporter import export as run_export
from ai_porter.core.paths import PathContext, build_context
from ai_porter.core.registry import Registry
from ai_porter.core.report import human, render_export, render_scan
from ai_porter.core.scanner import scan as run_scan
from ai_porter.core.verifier import verify_bundle

app = typer.Typer(no_args_is_help=True, help="扫描、打包并无损迁移 AI 工作环境配置。")
console = Console(width=None if sys.stdout.isatty() else 160)

HOME_OPTION = typer.Option(None, "--home", help="覆盖 HOME（测试沙箱用），也可用环境变量 AI_PORTER_HOME")


def _context(home: Path | None) -> PathContext:
    return build_context(home=home)


def _load_registry(ctx: PathContext) -> Registry:
    registry = Registry.load(user_dir=ctx.home / ".ai-porter" / "adapters")
    for err in registry.errors:
        console.print(f"[yellow]适配器加载失败：{err}[/]")
    return registry


def _resolve_password(mode: str, password: str | None) -> str | None:
    if mode != "vault":
        return None
    if password:
        console.print("[yellow]注意：--password 会留在 shell 历史里，建议改用环境变量或交互输入。[/]")
    pw = password or os.environ.get("AI_PORTER_PASSWORD")
    if not pw:
        pw = typer.prompt("保险箱口令", hide_input=True, confirmation_prompt=True)
    if len(pw) < 8:
        raise typer.BadParameter("口令至少 8 位")
    return pw


@app.command()
def scan(
    category: list[str] = typer.Option(None, "--category", "-c", help="按类别过滤：agent/mcp/gateway/runtime"),
    adapter: list[str] = typer.Option(None, "--adapter", "-a", help="按适配器 id 过滤"),
    secrets: bool = typer.Option(False, "--secrets", help="深度统计密钥命中数（较慢）"),
    files: bool = typer.Option(False, "--files", help="列出每个条目的文件"),
    home: Path = HOME_OPTION,
) -> None:
    """扫描本机 AI 资产，输出终端报告（只读）。"""
    ctx = _context(home)
    registry = _load_registry(ctx)
    result = run_scan(registry.select(category, adapter), ctx)
    render_scan(result, console, show_files=files, with_secrets=secrets)


@app.command()
def adapters(home: Path = HOME_OPTION) -> None:
    """列出已加载的适配器。"""
    registry = _load_registry(_context(home))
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
    password: str = typer.Option(None, "--password", help="vault 口令；建议用环境变量 AI_PORTER_PASSWORD 或交互输入"),
    category: list[str] = typer.Option(None, "--category", "-c"),
    adapter: list[str] = typer.Option(None, "--adapter", "-a"),
    force: bool = typer.Option(False, "--force", help="覆盖已存在的 bundle"),
    home: Path = HOME_OPTION,
) -> None:
    """打包资产为 bundle.aip，生成 manifest.json 与 MIGRATION_MANUAL.md。"""
    if mode not in ("redact", "vault"):
        raise typer.BadParameter("mode 只能是 redact 或 vault")
    if output.exists() and not force:
        raise typer.BadParameter(f"{output} 已存在，加 --force 覆盖")
    pw = _resolve_password(mode, password)

    ctx = _context(home)
    registry = _load_registry(ctx)
    result = run_scan(registry.select(category, adapter), ctx)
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


if __name__ == "__main__":
    app()
