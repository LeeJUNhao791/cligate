# cligate

[![CI](https://github.com/LeeJUNhao791/cligate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/cligate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/cligate?include_prereleases)](https://github.com/LeeJUNhao791/cligate/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

**Offline, strictly read-only, zero-dependency static gate auditing CLI tools for AI-agent readiness: catching interactive TTY prompt deadlocks (`CL1xx`), non-TTY ANSI/spinner stdout pollution & missing `--json` / exit-code contracts (`CL2xx`), code-to-doc `--flag` & subcommand hallucination drift across `README.md`/`AGENTS.md`/`SKILL.md` (`CL3xx`), and `--help` token budget bloat (`CL4xx`).**

> Preview release (`v0.1.0-preview.1` / PEP 440 `0.1.0rc1`): install from source in a fresh virtual environment (`pip install --no-deps -e .`). `cligate --version` prints `cligate 0.1.0-preview.1`.

*Pure Python 3.11+ standard library &middot; Zero third-party runtime dependencies &middot; 100% offline strictly read-only static analysis (never executes or imports target code) &middot; Cross-platform (Linux, macOS, Windows)*

[Offline demo output](docs/assets/cligate-demo-transcript.txt) &middot; [Demo runner](examples/run_demo.py) — *15-second terminal GIF and overview SVG are rendered locally using pure Python stdlib from real offline CLI runs against synthetic bundled fixtures ([`examples/agent-hostile-cli/`](examples/agent-hostile-cli/) vs [`examples/agent-ready-cli/`](examples/agent-ready-cli/)) with `.invalid` domains and harmless placeholder values (`sk-syntheticCliToken000000`, `C:\Users\synthetic-dev\shipctl.cfg`, scrubbed to `<REDACTED_SECRET>` and `<USER_HOME>`), never real repositories, live tokens, or host paths.*

![cligate 15-second offline AI-agent CLI readiness gate demo](docs/assets/cligate-demo.gif)

![cligate catches interactive TTY deadlocks, non-TTY stdout pollution, missing --json contracts, doc flag and subcommand drift, and --help token bloat vs agent-ready CLI pass](docs/assets/cligate-demo.svg)

---

## Why `cligate`?

AI coding agents invoke local CLI tools continuously across non-interactive subshells, pipes, and CI sandboxes — yet most human-centric CLIs silently break or waste agent budgets in four predictable ways: unguarded interactive prompts (`input()`, `getpass.getpass()`, `click.prompt`, `typer.confirm`, `rich.prompt`, `questionary`, `readline.question`, `inquirer.prompt`, `prompts()`, `@clack/prompts`) deadlock non-TTY sessions forever; progress bars, spinners, and raw `\r`/ANSI escape codes (`tqdm`, `rich.Progress`, `ora`, `\x1b[`, `\r`) pollute `stdout` and corrupt structured parsing while missing `--json`/`--format` flags force brittle prose scraping; stale `README.md`, `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, and `docs/**/*.md` examples instruct agents to pass deleted or renamed `--flags` and subcommands; and multi-thousand-token `--help` essays burn context windows every time an agent probes tool usage.

`cligate` audits CLI repositories statically offline using only the Python 3.11+ standard library — never executing or importing target code:

1. **`CL1xx` Interactive TTY Prompt Deadlocks** — Inspects Python AST and JS/TS/Go/Rust sources for interactive prompts invoked without an explicit `--yes`/`--non-interactive`/`--no-input`/`--force` bypass or `isatty()` guard (`CL101`), and flags interactive CLIs lacking both a non-interactive flag and `CI`/`NO_PROMPT` env handling (`CL102`).
2. **`CL2xx` Non-TTY Stdout Pollution & Structured Output Contracts** — Flags progress bars, spinners, and raw `\r`/ANSI sequences written to `stdout` without `stderr` routing or `isatty()` checks (`CL201`), and checks that CLIs registering flags/subcommands expose a machine-readable `--json` or `--format` contract (`CL202`).
3. **`CL3xx` Code-to-Doc Flag & Subcommand Hallucination Drift** — Extracts real flags and subcommands from source AST (`argparse`, `click`, `typer`, `commander`, `yargs`, `cobra`, `clap`) and cross-checks fenced CLI invocations in `README*.md`, `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, and `docs/**/*.md` to catch nonexistent `--flags` (`CL301`) and subcommands (`CL302`).
4. **`CL4xx` `--help` Token Budget Bloat & Exit-Code Contracts** — Estimates static `--help` token usage (`ceil(chars / 4)`) against `--max-help-tokens` (default `1500`) (`CL401`), and checks for a documented exit-code contract in `README.md` or CLI help (`CL402`).

**Ecosystem Positioning**: `cligate` complements [`leashcheck`](https://github.com/LeeJUNhao791/leashcheck) (workspace agent permissions), [`hookgate`](https://github.com/LeeJUNhao791/hookgate) (lifecycle hook contracts), [`memgate`](https://github.com/LeeJUNhao791/memgate) (persistent memory security & drift), [`skillgate`](https://github.com/LeeJUNhao791/skillgate) (AI Agent Skill gates), and [`mcpvet`](https://github.com/LeeJUNhao791/mcpvet) (MCP server SAST) by hardening the CLI tools agents invoke on every turn.

---

## 15-Second Quickstart

### Run without installing

```bash
PYTHONPATH=src python -B -m cligate --version
python -B examples/run_demo.py
```

### Install from editable checkout

```bash
python -m pip install --no-deps -e .
cligate --version
```

### Core CLI Workflow

```bash
# 1. Catch CL101-CL402 on synthetic agent-hostile CLI (exits 1) + create-only report bundle
cligate scan examples/agent-hostile-cli --out ./cligate-report

# 2. Verify the agent-ready CLI baseline passes cleanly (exits 0)
cligate scan examples/agent-ready-cli

# 3. Inspect deterministic rule catalog or tune --help budget / severity threshold
cligate rules --format markdown
cligate scan . --max-help-tokens 1500 --fail-on high --format json
```

---

## Deterministic Rule Table (`CL101`–`CL402`)

| Rule ID | Family | Severity | What It Catches |
| :---: | :---: | :---: | :--- |
| `CL101` | `CL1xx` | high | Interactive TTY prompt deadlock (`input()`, `getpass.getpass()`, `click.prompt/confirm`, `typer.prompt/confirm`, `rich.prompt`, `questionary`, `readline.question`, `inquirer.prompt`, `prompts()`, `@clack/prompts`) invoked without an explicit `--yes`/`--non-interactive`/`--no-input`/`--force` bypass or `isatty()` guard. |
| `CL102` | `CL1xx` | medium | Interactive CLI invokes stdin prompts but exposes no `--yes`/`--non-interactive`/`--no-input` escape hatch flag and handles neither `CI` nor `NO_PROMPT` environment variables. |
| `CL201` | `CL2xx` | high | Non-TTY stdout pollution from progress bars, spinners, or raw `\r`/ANSI escape codes (`tqdm`, `rich.Progress`, `ora`, `\x1b[`, `\r`) written to `stdout` without `stderr` routing or an `isatty()` check. |
| `CL202` | `CL2xx` | medium | CLI defines arguments or subcommands (`argparse`/`click`/`typer`/`commander`/`yargs`/`cobra`/`clap`) without exposing a structured machine-readable `--json` or `--format` output flag. |
| `CL301` | `CL3xx` | high | Hallucinated or drifted `--flag` inside fenced code blocks in `README*.md`, `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, or `docs/**/*.md` that does not exist in source AST (ignoring standard `--help`/`-h`/`--version`/`-V`). |
| `CL302` | `CL3xx` | high | Hallucinated or drifted subcommand documented for the repository's CLI binary name that does not match registered subcommands in source AST. |
| `CL401` | `CL4xx` | medium | Static `--help` descriptions, epilogs, and option help text exceeding `--max-help-tokens` (default `1500` estimated tokens via `ceil(chars / 4)`). |
| `CL402` | `CL4xx` | low | Info check flagging CLIs with no documented exit-code contract in `README.md` or CLI `--help` (non-blocking at default `--fail-on medium`). |

---

## CLI Reference & Three-State Exit Contract

| Command | Purpose | Key Flags |
| --- | --- | :--- |
| `cligate scan <target-dir>` | Strictly read-only offline static audit of a CLI repository (or single source file) for AI-agent readiness | `--format text\|json\|markdown\|html`, `--out <new-dir>`, `--max-help-tokens 1500`, `--fail-on high\|medium\|low`, `--max-files 500`, `--max-file-bytes 2097152` |
| `cligate rules` | Print deterministic `CL101`–`CL402` rule catalog and exit `0` | `--format text\|json\|markdown` |
| `cligate --version` | Print version (`cligate 0.1.0-preview.1`) and exit `0` | — |

### Three-State Exit Contract

| Exit | Status | Meaning |
| :---: | :---: | :--- |
| `0` | `pass` | Clean audit with zero blocking findings at or above `--fail-on` (or `rules` / `--version` succeeded). |
| `1` | `fail` | CLI repository audited; one or more blocking `CL101`–`CL402` findings met or exceeded `--fail-on`. |
| `2` | `error` | Invalid CLI args, missing target, unsupported file, oversized/binary input, `..` path traversal, symlink/Windows reparse-point escape, or existing `--out` directory (`E_OUTPUT_EXISTS`). |

---

## Honest Offline Boundaries & Security Guarantees

- **Strictly static AST/regex analysis vs runtime execution**: `cligate` never executes target CLI binaries, never imports target repository modules, and makes zero network or LLM calls. Flags or subcommands dynamically generated at runtime via reflection or external plugins are outside static visibility.
- **Synthetic bundled fixtures & pure-stdlib visual assets**: [`examples/agent-hostile-cli/`](examples/agent-hostile-cli/), [`examples/agent-ready-cli/`](examples/agent-ready-cli/), the transcript, overview SVG, and 15-second terminal GIF are generated offline via [`examples/run_demo.py`](examples/run_demo.py) using only the Python 3.11+ standard library and harmless `.invalid` synthetic fixtures.
- **Fail-closed safety & create-only outputs**: `scan` never mutates target directories; file count/size caps, `..` traversal guards, and POSIX symlink / Windows reparse-point refusals fail closed (`exit 2`); and `scan --out <new-dir>` enforces strict create-only semantics (`O_CREAT | O_EXCL`, `E_OUTPUT_EXISTS`).
- **Mandatory redaction & zero-script CSP HTML**: Automatically redacts OS home paths (`C:\Users\*`, `D:/Users/*`, mixed slashes, `/Users/*`, `/home/*`, `file://` URIs -> `<USER_HOME>`), secret prefixes (`sk-`, `ghp_`, `github_pat_`, `AKIA`, `ASIA`, `AIza`, `hf_`, `xoxb-`, `glpat-`, `Bearer ...` -> `<REDACTED_SECRET>`), and invisible BiDi/zero-width Unicode across stdout, stderr, and all reports, while enforcing `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';` in `report.html`.

---

## Verification

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [CHANGELOG.md](CHANGELOG.md), and [LICENSE](LICENSE).
