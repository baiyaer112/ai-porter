"""终端报告（rich）。"""
from __future__ import annotations

from rich.console import Console
from rich.table import Table

from ai_porter.core.models import Manifest
from ai_porter.core.scanner import ScanResult, count_secrets

RISK_STYLE = {"none": "dim", "low": "green", "medium": "yellow", "high": "red"}


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}GB"


def render_scan(result: ScanResult, console: Console, show_files: bool = False,
                with_secrets: bool = False) -> None:
    table = Table(title=f"AI 资产扫描（平台 {result.platform}）", header_style="bold cyan")
    table.add_column("适配器")
    table.add_column("类别")
    table.add_column("条目")
    table.add_column("类型")
    table.add_column("文件", justify="right")
    table.add_column("大小", justify="right")
    table.add_column("敏感度")
    table.add_column("密钥规则", justify="right")
    table.add_column("风险", justify="right")
    table.add_column("兼容 mac/win/wsl")

    total_files = total_bytes = 0
    for se in result.entries:
        sens = se.entry.sensitive or se.adapter.sensitive
        risk = "-"
        if with_secrets:
            high, total = count_secrets(se)
            risk = f"[red]{high}[/]/{total}" if high else (str(total) if total else "-")
        c = se.adapter.compat
        table.add_row(
            se.adapter.id, se.adapter.category, se.entry.id, se.entry.kind,
            str(se.payload_count), human(se.total_size),
            f"[{RISK_STYLE[sens]}]{sens}[/]", str(len(se.entry.secrets)), risk,
            f"{c.mac}/{c.windows}/{c.wsl}",
        )
        total_files += se.payload_count
        total_bytes += se.total_size

    console.print(table)
    console.print(f"合计：{len(result.entries)} 个条目 / {total_files} 个载荷 / {human(total_bytes)}")

    missing = [a.id for a in result.adapters if not result.detected.get(a.id)]
    if missing:
        console.print(f"[dim]未检测到安装痕迹的适配器：{', '.join(missing)}[/]")

    if show_files:
        for se in result.entries:
            if not se.files and not se.synthetic:
                continue
            console.print(f"\n[bold]{se.adapter.id}/{se.entry.id}[/]")
            for sf in se.files[:40]:
                console.print(f"  {sf.rel}  ({human(sf.size)})")
            for syn in se.synthetic:
                console.print(f"  {syn.rel}  (合成载荷，来源 {syn.source})")
            if len(se.files) > 40:
                console.print(f"  … 另有 {len(se.files) - 40} 个文件")


def render_export(manifest: Manifest, out, console: Console) -> None:
    table = Table(title="导出完成", header_style="bold green")
    table.add_column("项")
    table.add_column("值")
    table.add_row("bundle", str(out))
    table.add_row("模式", manifest.mode)
    table.add_row("条目", str(manifest.stats.items))
    table.add_row("体积", human(manifest.stats.bytes))
    table.add_row("密钥占位符", str(manifest.stats.secret_count))
    table.add_row("命中适配器", str(manifest.stats.adapters_hit))
    table.add_row("保险箱", manifest.crypto.vault_file if manifest.crypto else "-")
    table.add_row("跳过项", str(len(manifest.skipped)))
    console.print(table)
    if manifest.mode == "redact":
        console.print("[yellow]redact 模式：bundle 内不含任何明文密钥，导入后需自行补齐环境变量。[/]")
    else:
        console.print("[green]vault 模式：密钥已用口令加密，导入时输入口令即可回填。[/]")
