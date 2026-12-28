# cligate

[![CI](https://github.com/LeeJUNhao791/cligate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/cligate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/cligate?include_prereleases)](https://github.com/LeeJUNhao791/cligate/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

**面向 AI 代理就绪度审计的离线、严格只读、零依赖 CLI 工具静态门禁：精准拦截交互式 TTY 提示死锁（`CL1xx`）、非 TTY 场景 ANSI/进度条污染 stdout 及缺失 `--json`/退出码契约（`CL2xx`）、`README.md`/`AGENTS.md`/`SKILL.md` 中的 `--flag` 与子命令代码-文档幻觉漂移（`CL3xx`）以及 `--help` Token 预算膨胀（`CL4xx`）。**

> 预览版（`v0.1.0-preview.1` / PEP 440 `0.1.0rc1`）：建议在全新虚拟环境中从源码安装（`pip install --no-deps -e .`）。`cligate --version` 输出 `cligate 0.1.0-preview.1`。

*纯 Python 3.11+ 标准库 &middot; 零第三方运行时依赖 &middot; 100% 离线严格只读静态分析（绝不执行或导入目标仓库代码） &middot; 跨平台（Linux / macOS / Windows）*

[离线演示输出](docs/assets/cligate-demo-transcript.txt) &middot; [演示运行脚本](examples/run_demo.py) — *15 秒终端 GIF 与概览 SVG 完全由 Python 标准库在本地基于内置合成样例（[`examples/agent-hostile-cli/`](examples/agent-hostile-cli/) 与 [`examples/agent-ready-cli/`](examples/agent-ready-cli/)）的真实离线 CLI 运行结果渲染，仅使用 `.invalid` 域名与无害占位值（`sk-syntheticCliToken000000`、`C:\Users\synthetic-dev\shipctl.cfg`，全报告自动脱敏为 `<REDACTED_SECRET>` 与 `<USER_HOME>`），绝不包含真实仓库、有效密钥或宿主机路径。*

![cligate 15 秒离线 AI 代理 CLI 就绪度门禁演示](docs/assets/cligate-demo.gif)

![cligate 捕获交互式 TTY 死锁、非 TTY 标准输出污染、缺失 --json 契约、文档参数与子命令漂移以及 --help 膨胀 vs 代理就绪 CLI 通过对比概览](docs/assets/cligate-demo.svg)

---

## 为什么需要 `cligate`？

AI 编程代理会在非交互式子进程、管道与 CI 沙盒中高频调用各类本地 CLI 工具，但大多数面向人工终端设计的 CLI 往往会在四个典型环节静默卡死或浪费上下文预算：未受保护的交互式提示（`input()`、`getpass.getpass()`、`click.prompt`、`typer.confirm`、`rich.prompt`、`questionary`、`readline.question`、`inquirer.prompt`、`prompts()`、`@clack/prompts`）会在无 TTY 环境下永久死锁；进度条、旋转动画以及原始 `\r`/ANSI 转义序列（`tqdm`、`rich.Progress`、`ora`、`\x1b[`、`\r`）直接输出到 `stdout` 会破坏结构化解析，而缺少 `--json`/`--format` 参数会迫使代理脆弱地抓取自然语言文本；过期的 `README.md`、`AGENTS.md`、`CLAUDE.md`、`SKILL.md` 与 `docs/**/*.md` 示例会误导代理传入已删除或已改名的 `--flag` 和子命令；而长达数千 Token 的 `--help` 文本会在每次工具探测时白白消耗上下文窗口。

`cligate` 仅使用 Python 3.11+ 标准库离线静态审计 CLI 仓库，绝不执行或导入目标仓库代码：

1. **`CL1xx` 交互式 TTY 提示死锁** — 通过 Python AST 及 JS/TS/Go/Rust 静态解析识别缺少 `--yes`/`--non-interactive`/`--no-input`/`--force` 旁路或 `isatty()` 保护的交互式输入调用（`CL101`），并检出既无非交互标志又未处理 `CI`/`NO_PROMPT` 环境变量的交互式 CLI（`CL102`）。
2. **`CL2xx` 非 TTY 标准输出污染与结构化输出契约** — 检出未路由至 `stderr` 且未检查 `isatty()` 即向 `stdout` 输出进度条、旋转器或原始 `\r`/ANSI 序列的行为（`CL201`），并核验已注册参数/子命令的 CLI 是否提供 `--json` 或 `--format` 机器可读输出契约（`CL202`）。
3. **`CL3xx` 代码-文档参数与子命令幻觉漂移** — 从源码 AST（`argparse`、`click`、`typer`、`commander`、`yargs`、`cobra`、`clap`）提取真实注册的参数与子命令，并与 `README*.md`、`AGENTS.md`、`CLAUDE.md`、`SKILL.md`、`docs/**/*.md` 代码块中的 CLI 调用逐一核对，捕获不存在的 `--flag`（`CL301`）与子命令（`CL302`）。
4. **`CL4xx` `--help` Token 预算膨胀与退出码契约** — 按 `ceil(chars / 4)` 静态估算 `--help` 文本预算并与 `--max-help-tokens`（默认 `1500`）比对（`CL401`），同时检查 `README.md` 或 CLI 帮助信息是否声明了明确的退出码契约（`CL402`）。

**生态定位**：`cligate` 与 [`leashcheck`](https://github.com/LeeJUNhao791/leashcheck)（工作区代理权限审计）、[`hookgate`](https://github.com/LeeJUNhao791/hookgate)（生命周期 Hook 契约门禁）、[`memgate`](https://github.com/LeeJUNhao791/memgate)（持久化记忆安全与漂移门禁）、[`skillgate`](https://github.com/LeeJUNhao791/skillgate)（AI Agent Skill 门禁）及 [`mcpvet`](https://github.com/LeeJUNhao791/mcpvet)（MCP 服务端 SAST）形成互补，专门把关 AI 代理每轮调用的 CLI 工具接口质量。

---

## 15 秒快速上手

### 免安装直接运行

```bash
PYTHONPATH=src python -B -m cligate --version
python -B examples/run_demo.py
```

### 从源码可编辑安装

```bash
python -m pip install --no-deps -e .
cligate --version
```

### 核心工作流示例

```bash
# 1. 在合成代理不友好 CLI 样例上捕获 CL101-CL402（退出码 1）并生成只创建报告包
cligate scan examples/agent-hostile-cli --out ./cligate-report

# 2. 验证代理就绪 CLI 基线样例干净通过（退出码 0）
cligate scan examples/agent-ready-cli

# 3. 查看确定性规则目录，或调整 --help Token 预算与阻断阈值
cligate rules --format markdown
cligate scan . --max-help-tokens 1500 --fail-on high --format json
```

---

## 确定性检测规则表（`CL101`–`CL402`）

| 规则编号 | 规则族 | 严重级别 | 检测内容 |
| :---: | :---: | :---: | :--- |
| `CL101` | `CL1xx` | high | 交互式 TTY 提示死锁：`input()`、`getpass.getpass()`、`click.prompt/confirm`、`typer.prompt/confirm`、`rich.prompt`、`questionary`、`readline.question`、`inquirer.prompt`、`prompts()`、`@clack/prompts` 在缺少 `--yes`/`--non-interactive`/`--no-input`/`--force` 旁路或 `isatty()` 守卫时直接调用。 |
| `CL102` | `CL1xx` | medium | 交互式 CLI 缺少非交互逃生通道：存在交互式输入调用，但既未提供 `--yes`/`--non-interactive`/`--no-input` 参数，也未处理 `CI` 或 `NO_PROMPT` 环境变量。 |
| `CL201` | `CL2xx` | high | 非 TTY 标准输出污染：进度条、旋转动画或原始 `\r`/ANSI 转义序列（`tqdm`、`rich.Progress`、`ora`、`\x1b[`、`\r`）在未路由至 `stderr` 且无 `isatty()` 判断的情况下直接写入 `stdout`。 |
| `CL202` | `CL2xx` | medium | 缺失结构化机器可读输出契约：CLI 定义了参数或子命令（`argparse`/`click`/`typer`/`commander`/`yargs`/`cobra`/`clap`），但未暴露 `--json` 或 `--format` 输出参数。 |
| `CL301` | `CL3xx` | high | 文档与代理指令文件中的 `--flag` 幻觉漂移：`README*.md`、`AGENTS.md`、`CLAUDE.md`、`SKILL.md` 或 `docs/**/*.md` 代码块中记载的参数未在源码 AST 中注册（自动忽略通用参数 `--help`/`-h`/`--version`/`-V`）。 |
| `CL302` | `CL3xx` | high | 文档与代理指令文件中的子命令幻觉漂移：文档中针对本仓库 CLI 二进制名记载的子命令未在源码 AST 中注册。 |
| `CL401` | `CL4xx` | medium | `--help` 静态文本与说明描述 Token 预算膨胀，超出 `--max-help-tokens`（默认按 `ceil(chars / 4)` 估算为 `1500` Token）。 |
| `CL402` | `CL4xx` | low | 信息提示项：检出 `README.md` 或 CLI 帮助文本未文档化退出码契约（默认 `--fail-on medium` 下不阻断退出码）。 |

---

## CLI 参考与三态退出码契约

| 命令 | 用途 | 关键参数 |
| --- | --- | :--- |
| `cligate scan <target-dir>` | 对 CLI 仓库目录（或单源码文件）执行严格只读离线静态 AI 代理就绪度审计 | `--format text\|json\|markdown\|html`, `--out <new-dir>`, `--max-help-tokens 1500`, `--fail-on high\|medium\|low`, `--max-files 500`, `--max-file-bytes 2097152` |
| `cligate rules` | 输出确定性 `CL101`–`CL402` 规则目录并退出 `0` | `--format text\|json\|markdown` |
| `cligate --version` | 输出版本号（`cligate 0.1.0-preview.1`）并退出 `0` | — |

### 三态退出码契约

| 退出码 | 状态 | 含义 |
| :---: | :---: | :--- |
| `0` | `pass` | 审计通过，无达到或超过 `--fail-on` 阈值的阻断项（或 `rules` / `--version` 执行成功）。 |
| `1` | `fail` | CLI 仓库已完成审计；至少一条阻断性 `CL101`–`CL402` 问题达到或超过 `--fail-on` 阈值。 |
| `2` | `error` | CLI 参数无效、目标缺失、不支持的文件类型、文件超限或二进制输入、`..` 路径穿越、软链接/Windows 重解析点逃逸，或已存在的 `--out` 目录被拒（`E_OUTPUT_EXISTS`）。 |

---

## 诚实离线边界与安全保证

- **严格静态 AST/正则分析与运行时边界**：`cligate` 绝不执行目标 CLI 二进制文件，绝不导入目标仓库模块，且零网络、零 LLM 调用；通过运行时反射或外部插件动态注册的参数与子命令超出静态分析可见范围。
- **纯合成演示样例与纯标准库视觉资产**：[`examples/agent-hostile-cli/`](examples/agent-hostile-cli/)、[`examples/agent-ready-cli/`](examples/agent-ready-cli/)、演示文本、概览 SVG 与 15 秒终端 GIF 均通过 [`examples/run_demo.py`](examples/run_demo.py) 仅使用 Python 3.11+ 标准库与无害 `.invalid` 合成样例离线生成。
- **失败关闭安全护栏与只创建输出**：`scan` 绝不修改扫描目标目录；强制执行文件数/体积上限、`..` 穿越拒绝与 POSIX 软链接 / Windows 重解析点拒绝（`exit 2`）；`scan --out <new-dir>` 严格采用只创建语义（`O_CREAT | O_EXCL`，`E_OUTPUT_EXISTS`）。
- **强制脱敏与零脚本 CSP HTML**：跨 stdout、stderr 及全部报告自动将宿主机路径（`C:\Users\*`、`D:/Users/*`、混合斜杠、`/Users/*`、`/home/*`、`file://` URI -> `<USER_HOME>`）、密钥前缀（`sk-`、`ghp_`、`github_pat_`、`AKIA`、`ASIA`、`AIza`、`hf_`、`xoxb-`、`glpat-`、`Bearer ...` -> `<REDACTED_SECRET>`）及不可见 BiDi/零宽 Unicode 脱敏转义，并在 `report.html` 强制执行 `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';`。

---

## 本地验证

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

另见 [CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)、[CHANGELOG.md](CHANGELOG.md) 与 [LICENSE](LICENSE)。
