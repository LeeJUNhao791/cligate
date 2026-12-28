# Changelog

All notable changes to `cligate` are documented in this file.

## [0.1.0-preview.1] - 2026-12-28

### Added
- **Pure Python 3.11+ stdlib CLI** (`cligate scan`, `cligate rules`, `cligate --version` -> `cligate 0.1.0-preview.1`, PEP 440 `0.1.0rc1`) with zero third-party runtime dependencies, 100% offline strictly read-only static analysis (never executes or imports target code), and strict `0` / `1` / `2` exit codes.
- **Multi-language static CLI surface parser**:
  - Python AST (`ast`) extractor supporting `argparse`, `click`, `typer`, `rich.prompt`, `questionary`, `getpass`, `tqdm`, and `rich.progress`.
  - Static extractors for JS/TS (`commander`, `yargs`, `readline`, `inquirer`, `prompts`, `@clack/prompts`, `ora`), Go (`cobra`, `flag`), and Rust (`clap`, `dialoguer`, `inquire`, `indicatif`).
  - Manifest binary name discovery via `pyproject.toml`, `package.json`, `Cargo.toml`, and `go.mod` plus fenced code block invocation parsing across `README*.md`, `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, and `docs/**/*.md`.
- **Deterministic `CL1xx`–`CL4xx` rule engine**:
  - `CL101` (`high`, blocking): Interactive TTY prompt deadlocks invoked without an explicit `--yes`/`--non-interactive`/`--no-input`/`--force` bypass or `isatty()` guard.
  - `CL102` (`medium`, blocking): Missing non-interactive escape hatch (`--yes`/`--non-interactive`/`--no-input` flag or `CI`/`NO_PROMPT` env handling) in interactive CLIs.
  - `CL201` (`high`, blocking): Non-TTY stdout pollution from progress bars, spinners, or raw `\r`/ANSI escape codes (`tqdm`, `rich.Progress`, `ora`, `\x1b[`, `\r`) written to `stdout` without `stderr` routing or `isatty()` checks.
  - `CL202` (`medium`, blocking): Missing structured machine-readable output contract (`--json` / `--format`) in CLIs defining arguments or subcommands.
  - `CL301` (`high`, blocking): Hallucinated or drifted `--flag` documented in `README*.md`, `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, or `docs/**/*.md` that does not exist in source AST (ignoring standard global flags `--help`/`-h`/`--version`/`-V`).
  - `CL302` (`high`, blocking): Hallucinated or drifted subcommand documented for the repository's CLI binary that does not exist in source AST.
  - `CL401` (`medium`): `--help` static text and description token budget bloat (`ceil(chars / 4)`) exceeding `--max-help-tokens` (default `1500`).
  - `CL402` (`low`, info): Missing documented exit-code contract in `README.md` or CLI help.
- **Fail-closed safety, hardened reports & pure-stdlib visual demo**:
  - Rejects `..` path traversal, POSIX symlinks, Windows reparse points/junctions, oversized files/repos, and existing `--out` paths (`E_OUTPUT_EXISTS`, `exit 2`, `O_CREAT | O_EXCL`).
  - Create-only `scan --out <new-dir>` emits `report.json`, `report.md`, and zero-script CSP-hardened `report.html` (`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';`) with mandatory `<USER_HOME>` and `<REDACTED_SECRET>` redaction.
  - Bundled synthetic `examples/agent-hostile-cli/` and `examples/agent-ready-cli/` fixtures, offline demo runner (`examples/run_demo.py`) with pure-stdlib 15-second terminal GIF & overview SVG assets, and comprehensive `unittest` suite.
