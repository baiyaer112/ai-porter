"""终端报告（rich）。"""
from __future__ import annotations

from collections import Counter

from rich.console import Console
from rich.table import Table

from ai_porter.core.models import Manifest, PlanResult
from ai_porter.core.scanner import ScanResult, count_secrets

RISK_STYLE = {"none": "dim", "low": "green", "medium": "yellow", "high": "red"}
ACTION_STYLE = {"CREATE": "green", "MERGE": "cyan", "REPLACE": "yellow",
                "SKIP": "dim", "MANUAL": "magenta"}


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


def render_plan(plan: PlanResult, console: Console, show_diff: bool = False) -> None:
    table = Table(title=f"导入计划（目标 {plan.target_platform}，模式 {plan.mode}）",
                  header_style="bold cyan")
    for col in ("条目", "动作", "目标路径", "转换", "缺失密钥", "备注"):
        table.add_column(col, overflow="fold")
    for action in plan.actions:
        note = action.reason or "; ".join(action.warnings[:2]) or "-"
        table.add_row(action.item_id,
                      f"[{ACTION_STYLE[action.action]}]{action.action}[/]",
                      action.target_path or "-",
                      str(len(action.conversions)) if action.conversions else "-",
                      ",".join(action.missing_secrets) or "-",
                      note)
    console.print(table)

    counts = Counter(a.action for a in plan.actions)
    console.print("合计：" + " / ".join(f"{k} {v}" for k, v in counts.items())
                  + f"；需手动处理 {len(plan.manual_items)} 项")
    if plan.unresolved_secrets:
        console.print(f"[yellow]未解析密钥 {len(plan.unresolved_secrets)} 个："
                      f"{', '.join(plan.unresolved_secrets)}[/]")
    if plan.missing_commands:
        console.print(f"[yellow]目标机缺失命令：{', '.join(plan.missing_commands)}[/]")
    for warning in plan.warnings:
        console.print(f"[dim]{warning}[/]")
    if show_diff:
        for action in plan.actions:
            if action.diff:
                console.print(f"\n[bold]{action.item_id}[/]\n{action.diff}")


def render_import(result, console: Console) -> None:
    table = Table(title="导入完成", header_style="bold green")
    table.add_column("项")
    table.add_column("值")
    table.add_row("备份快照", str(result.backup_dir))
    table.add_row("写入文件", str(len(result.written)))
    table.add_row("新建", str(len(result.created)))
    table.add_row("覆盖/合并", str(len(result.modified)))
    table.add_row("跳过", str(len(result.skipped)))
    table.add_row("迁移手册", str(result.manual_path or "-"))
    table.add_row("runtime 脚本", str(result.runtime_script or "-"))
    table.add_row("runtime 已执行", str(len(result.runtime_applied)))
    console.print(table)
    for error in result.errors:
        console.print(f"[red]错误：{error}[/]")
    console.print(f"[dim]回滚：ai-porter rollback --backup-id {result.backup_dir.name}[/]")


def render_rollback(result, console: Console) -> None:
    table = Table(title=f"回滚 {result.backup_id}", header_style="bold cyan")
    table.add_column("项")
    table.add_column("数量")
    for label, items in (("还原", result.restored), ("删除新建", result.deleted),
                         ("清理空目录", result.removed_dirs), ("跳过", result.skipped)):
        table.add_row(label, str(len(items)))
    console.print(table)
    for item in result.skipped:
        console.print(f"[yellow]跳过：{item}[/]")
    for error in result.errors:
        console.print(f"[red]错误：{error}[/]")
    console.print("[dim]说明：rollback 只做文件级还原，不卸载 runtime 包。[/]")


def render_backups(backups, console: Console) -> None:
    table = Table(title="可回滚的备份快照", header_style="bold cyan")
    for col in ("backup-id", "时间", "目标平台", "覆盖/合并", "新建", "bundle"):
        table.add_column(col)
    for item in backups:
        table.add_row(item.backup_id, item.created_at, item.platform,
                      str(item.modified), str(item.created), item.bundle_id[:8])
    console.print(table)
    if not backups:
        console.print("[dim]没有备份快照。[/]")
