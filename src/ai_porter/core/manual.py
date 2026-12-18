"""目标机定制版 MIGRATION_MANUAL.md 生成（零明文密钥）。"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from ai_porter.core.models import PlanResult, RuntimeApplyRecord


def render_manual(plan: PlanResult, *, backup_dir: Path | None = None,
                  runtime_script: Path | None = None, written: list[str] | None = None,
                  bundle_path: Path | None = None,
                  runtime_applied: list[RuntimeApplyRecord] | None = None) -> str:
    lines: list[str] = [
        "# ai-porter 迁移手册（目标机）",
        "",
        f"- 生成时间：{datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"- 源系统：{plan.source.os} {plan.source.os_version} / {plan.source.arch}",
        f"- 目标平台：{plan.target_platform}（HOME={plan.home}）",
        f"- 模式：{plan.mode}",
    ]
    if bundle_path:
        lines.append(f"- bundle：`{bundle_path}`")
    if backup_dir:
        lines.append(f"- 备份快照：`{backup_dir}`")

    if plan.unresolved_secrets:
        lines += ["", "## 🔴 未填充满的密钥（导入前必须处理）", "",
                  "以下占位符在导入时未能解析，相关条目已按策略处理（结构化文件降级为 MANUAL，不落盘）：", ""]
        by_name: dict[str, list[str]] = {}
        for action in plan.actions:
            for name in action.missing_secrets:
                by_name.setdefault(name, []).append(action.item_id)
        for name in sorted(by_name):
            lines.append(f"- `{{{{{name}}}}}` — 涉及 {len(by_name[name])} 个条目："
                         + "、".join(f"`{i}`" for i in by_name[name][:5]))

    auto = [a for a in plan.actions if a.action in ("CREATE", "MERGE", "REPLACE")]
    lines += ["", "## ✅ 已自动迁移", ""]
    if auto:
        for action in auto:
            conversions = "；".join(f"{c.kind}: {c.from_} → {c.to}" for c in action.conversions[:4])
            note = f"（{conversions}）" if conversions else ""
            lines.append(f"- `{action.action}` {action.target_path or action.item_id}{note}")
    else:
        lines.append("- 无")

    lines += ["", "## ⚠️ 需手动处理", ""]
    manual_actions = [a for a in plan.actions if a.action == "MANUAL"]
    if manual_actions or plan.manual_items:
        for action in manual_actions:
            lines.append(f"- `{action.item_id}` — {action.reason or '需人工处理'}"
                         + (f"；目标：{action.target_path}" if action.target_path else ""))
        for record in plan.manual_items:
            lines.append(f"- `{record.id}` — {record.reason}"
                         + (f"；建议：{record.advice}" if record.advice else ""))
    else:
        lines.append("- 无")
    if plan.missing_commands:
        lines += ["", "目标机缺失的命令：", ""]
        lines += [f"- `{name}`" for name in plan.missing_commands]
    path_issues = sorted({w for a in plan.actions for w in a.warnings
                          if w.startswith("path-not-found")})
    if path_issues:
        lines += ["", "配置中引用但目标机不存在的路径（配置已保留，请按需创建或修改）：", ""]
        lines += [f"- {w.split(': ', 1)[-1]}" for w in path_issues[:30]]

    skipped = [a for a in plan.actions if a.action == "SKIP"]
    lines += ["", "## ⏭️ 已跳过", ""]
    if skipped:
        for action in skipped:
            lines.append(f"- `{action.item_id}` — {action.reason or 'skip'}")
    else:
        lines.append("- 无")

    lines += ["", "## 📦 Runtime 依赖", ""]
    if plan.runtime:
        for record in plan.runtime:
            lines.append(f"- {record.ecosystem}/{record.kind}：{record.count} 项")
        if runtime_script:
            lines.append(f"- 恢复脚本（默认不执行，需审阅后手动运行）：`{runtime_script}`")
        if runtime_applied:
            lines.append(f"- 已执行 {len(runtime_applied)} 条命令，日志见备份目录 `runtime.log`")
    else:
        lines.append("- 无")

    lines += ["", "## 🔙 回滚", "",
              "```bash",
              "ai-porter rollback --list                 # 查看可回滚快照",
              "ai-porter rollback --backup-id <timestamp> # 还原到导入前（文件级，不卸载包）",
              "```", ""]
    return "\n".join(lines)
