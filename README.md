<div align="center">
  <img src="assets/logo.svg" alt="ai-porter" width="220">
  <h1>ai-porter</h1>
  <p>扫描、打包并无损迁移 macOS / Windows（原生与 WSL2）上的 <strong>AI 工作环境配置</strong></p>
</div>

覆盖四类资产：全局 Agent 规范与 Skills、MCP Servers、网关/代理/隧道配置、运行时依赖清单。

只打包配置与声明式清单，**不打包**模型权重、`node_modules`、编辑器扩展目录与会话缓存。

## 安装

```bash
uv venv && uv pip install -e .     # 或：pip install -e .
```

## 快速开始

```bash
ai-porter adapters                      # 查看已加载的适配器
ai-porter scan                          # 只读扫描，输出终端表格
ai-porter scan --secrets --files        # 额外统计密钥命中数、列出文件

ai-porter export -o bundle.aip                      # 默认 redact：脱敏，可安全入库
ai-porter export -o bundle.aip --mode vault         # 加密保险箱，交互输入口令

ai-porter verify bundle.aip                          # 校验完整性 + 明文密钥/源机器路径残留
ai-porter verify bundle.aip --password "…"           # vault 模式顺带验证保险箱可解密

# —— 目标机 ——
ai-porter plan   bundle.aip                          # 只读 Dry-Run：动作、转换、缺失密钥与命令
ai-porter plan   bundle.aip --diff                   # 逐文件 unified diff（密钥已打码）
ai-porter plan   bundle.aip --platform windows       # 跨平台预览（不写任何文件）
ai-porter import bundle.aip                          # 备份 → 原子写 → 回滚清单 → 目标机手册
ai-porter import bundle.aip -y --on-missing-secret fail
ai-porter rollback --list                            # 查看可回滚快照
ai-porter rollback --backup-id 20261218T020000Z      # 还原到导入前（文件级）
```

所有子命令都支持 `--home <目录>`（或环境变量 `AI_PORTER_HOME`）覆盖 HOME，用于隔离测试；`--category` / `--adapter` 支持重复传参或逗号分隔。

`export` 产出 zip 包 `bundle.aip`：

```
manifest.json          源系统信息、适配器、条目、SHA-256、密钥与路径变换记录
payload/<adapter>/…    脱敏后的配置（密钥已替换为 {{ENV_VAR}} 占位符）
vault/secrets.enc      仅 vault 模式：AES-256-GCM 密文
MIGRATION_MANUAL.md    已跳过 / 需手动处理清单与替代建议
```

## 迁移到目标机

`plan` → `import` → `rollback` 三步闭环，遵循「先预览、后变更、可回滚」。

| 命令 | 作用 |
|---|---|
| `plan` | **绝对只读**：不写任何文件、不创建备份目录。输出每个条目的动作（`CREATE` / `MERGE` / `REPLACE` / `SKIP` / `MANUAL`）、跨平台转换、缺失密钥与缺失命令 |
| `import` | 内存里先算好计划 → 建时间戳备份 → 同目录临时文件 + `os.replace` 原子写 → 写 `rollback_manifest.json` → 生成目标机手册与 runtime 恢复脚本 |
| `rollback` | 按快照精确还原：覆盖/合并的文件恢复原内容与权限位，新建的文件删除、本次新建的空目录逆序清理；幂等，导入后被改动的文件默认跳过（`--force` 强制） |

常用选项：`--platform auto|mac|windows|wsl`、`--env-file`、`--password`、`--diff`、`--conflict overwrite|keep-target`、`--yes`、`--on-missing-secret warn|prompt|fail`、`--apply-runtime`、`--manual-out`、`--list`、`--backup-id`。

行为要点：

- **平台分离**：同一个包可以在原生 Windows 跑一次（GUI 客户端配置落到 `%APPDATA%`），再在 WSL2 里跑一次（CLI Agent 与 `~/.zshrc` / `~/.bashrc` 标记块），互不干扰；`${APP_SUPPORT}` 在 WSL 判为不适用并写进手册。跨平台只允许 `plan` 预览，`import` 会拒绝。
- **处理顺序**：解析密钥占位符 → 反向展开（JSON 的 **key 与 value** 都展开，分隔符按目标平台）→ 与目标机文件合并。
- **Windows MCP 适配**：`npx` / `npm` / `pnpm` / `yarn` 自动改写为 `cmd /c <命令> …`（已是 `cmd /c` 时幂等），`${BREW_PREFIX}/bin/uvx` 还原为 `uvx` 并用 `which` 检测目标机是否可用。
- **合并策略**：`deep` 递归合并（同名叶子键 bundle 覆盖，数组保序去重、对象数组按 `name`/`id` 合并）、`keys` 只动 bundle 里的顶层键、`replace` 整文件替换、`skip-if-exists` 存在即跳过、`block` 锚点块幂等替换/追加（绝不整文件覆盖 rc）、`manual` 永不落盘。
- **JSONC 注释保护**：优先在原文上只替换/插入变化的顶层成员，注释、缩进、尾逗号原样保留；无法安全定位时整体重写并在 `plan` 标注 `comments-may-reformat`。
- **密钥回填**：vault 凭口令回填；redact 按「进程环境变量 → `--env-file` → 交互输入」解析，仍未解析的占位符在结构化文件里会把该条目降级为 `MANUAL`（不落盘），并在手册顶部高亮列出。
- **runtime 解耦**：默认只生成 `restore_runtime.sh` / `.ps1` 供审阅；只有 `--apply-runtime` 才真正执行并记日志。`rollback` 只做文件级还原，不卸载包。
- **零明文**：diff、目标机手册、`rollback_manifest.json` 中密钥一律打码。

## 安全模型

| 机制 | 说明 |
|---|---|
| 默认不裸奔 | 只有 `redact` 与 `vault` 两种模式，没有明文导出 |
| redact | 密钥替换为 `{{ENV_VAR_NAME}}` 占位符，明文直接丢弃 |
| vault | 占位符 + 口令加密的保险箱（PBKDF2-SHA256 60 万次迭代 → AES-256-GCM），导入时凭口令回填 |
| 永不打包 | `merge: manual` 的条目：SSH 私钥、各工具登录凭据、cloudflared 凭据、Ollama 权重、插件市场目录 |
| 处理顺序 | 先脱敏、再做路径变换，变换记录里不会残留明文密钥 |
| 口令传递 | 推荐交互输入或环境变量 `AI_PORTER_PASSWORD`，不要用 `--password`（会进 shell 历史） |

## Adapter（声明式，可扩展）

所有扫描规则都在 YAML 里，业务代码不含任何工具路径：

- 内置：`src/ai_porter/adapters/{agent,mcp,gateway,runtime}/*.yaml`
- 用户扩展：`~/.ai-porter/adapters/*.yaml`，同 `id` 覆盖内置

```yaml
schema_version: 1
id: claude-desktop            # 全局唯一
name: Claude Desktop
category: mcp                 # agent | mcp | gateway | runtime
compat:                       # 跨平台兼容级别：full | partial | manual | none
  mac: full
  windows: partial
  wsl: manual
  notes: "..."
  manual_steps: ["..."]       # 写入 MIGRATION_MANUAL.md
detect:
  mac: ["${HOME}/Library/Application Support/Claude"]
  commands: ["claude"]
sensitive: high               # none | low | medium | high
entries:
  - id: mcp-config
    kind: file                # file | dir | glob | shell_block | command
    mac: ["${HOME}/Library/Application Support/Claude/claude_desktop_config.json"]
    windows: ["${APPDATA}/Claude/claude_desktop_config.json"]
    format: json              # json | jsonc | toml | yaml | ini | text | plist
    merge: deep               # deep | keys | replace | skip-if-exists | block | manual
    secrets:                  # 显式密钥声明（与内置扫描器叠加）
      - {path: "$.mcpServers.*.env.*", kind: env_value}
    transforms:               # 导出时的值变换
      - {path: "$.mcpServers.*.command", kind: executable}
      - {path: "$.mcpServers.*.args[*]", kind: path}
```

要点：

- 路径模板占位符：`${HOME}` `${APP_SUPPORT}` `${XDG_CONFIG_HOME}` `${BREW_PREFIX}` `${APPDATA}` `${LOCALAPPDATA}` `${PROGRAMDATA}`
- JSONPath 子集：`$` `.key` `.*` `[n]` `[*]` `["含点键名"]` `..key` `..*`
- 结构化处理（按 JSONPath 精确替换）仅用于 JSON/JSONC；TOML/YAML/文本走逐行处理，保留原格式与注释
- `kind: shell_block` 只提取标记块与匹配到的变量行，绝不整文件覆盖目标机 rc
- `kind: command` 只导出清单（如 `brew list --formula`），导入时按 `restore` 模板重放

## 测试

```bash
uv pip install -e ".[dev]"
.venv/bin/python -m pytest -q            # 78 项：安全红线 + 引擎 + 导入回滚 + 端到端

# 合成 AI 环境（隔离沙箱，密钥全为「格式真实、值无效」的假值）
python3 scripts/make_fixture_home.py --root /tmp/aip-lab/home
.venv/bin/ai-porter scan   --home /tmp/aip-lab/home -c agent,mcp,gateway
.venv/bin/ai-porter export -o /tmp/aip-lab/fixture.aip --home /tmp/aip-lab/home -c agent,mcp,gateway --force
.venv/bin/ai-porter verify /tmp/aip-lab/fixture.aip

# 目标机闭环（沙箱里跑完整流程）
.venv/bin/ai-porter plan     /tmp/aip-lab/fixture.aip --home /tmp/aip-lab/target --diff
.venv/bin/ai-porter import   /tmp/aip-lab/fixture.aip --home /tmp/aip-lab/target -y
.venv/bin/ai-porter rollback --home /tmp/aip-lab/target -y
```

- fixture 覆盖：JSON/JSONC/TOML/YAML、绝对路径写在**键**里、shell 标记块、SSH Host 块、launchd plist、超限文件、二进制、文档里的示例值、`merge: manual` 的凭据
- `tests/test_security_redlines.py`：bundle 内不得出现任何植入密钥、不得残留源机器路径、凭据类条目永不入包、导出与 `plan` 只读、Zip Slip 恶意包拦截、diff 零明文、提交闸门有效
- `tests/test_phase2_engine.py`：Zip Slip、平台探测与路径矩阵、后缀打分映射、反向展开、`cmd /c` 幂等、JSONC 局部补丁与回退、冲突策略、块合并、密钥四级优先级
- `tests/test_import_rollback.py`：备份与回滚清单、权限位还原、导入后改动保护、幂等、跨平台拒绝、`fail` 模式落盘前中止
- `tests/test_phase2_e2e.py`：Mac→Mac、Mac→Windows（`%APPDATA%` + `npx → cmd /c`）、WSL2 与 Windows 分离导入、JSON 键名反向展开、JSONC 注释保留、redact 回填告警、import→rollback 完好还原
- runtime 类适配器会调用真实系统命令（brew/npm/uv…），测试时用 `-c agent,mcp,gateway` 排除
- Windows 下 `Path.home()` 只看 `USERPROFILE`，必须用 `--home` 才能隔离

## 只读探针

`scripts/probe_scan.py` 是不依赖本包的独立脚本（纯标准库），用于快速摸底：

```bash
python3 scripts/probe_scan.py                      # 终端报告，密钥只显示前缀
python3 scripts/probe_scan.py --json out.json      # 结构化结果（不含明文密钥）
python3 scripts/probe_scan.py --secrets-out        # 敏感数据明文清单 → ~/.ai-porter/sensitive/（0600，仓库之外）
```

## 路线图

- [x] Phase 1：Adapter 注册表、密钥扫描器、`scan`、`export`（redact / vault）
- [x] 测试底座：`verify` 校验、`--home` 隔离、合成 fixture 沙箱、A 组安全红线用例
- [x] Phase 2：跨平台路径映射、JSON 深度合并、`plan` / `import` / `rollback`、目标机 `MIGRATION_MANUAL.md`
- [x] Phase 3：合并 / 映射 / 回滚 / 端到端测试与文档
- [ ] 后续：套壳 Web UI、更多适配器、Windows 真机验证
