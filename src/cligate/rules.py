"""Deterministic CL101-CL402 static rule catalog and evaluation engine for AI-agent CLI readiness."""

from __future__ import annotations

from typing import Any

from cligate.models import Finding, RepoCliSurface, RuleSpec, SEVERITY_RANK
from cligate.safety import DEFAULT_MAX_HELP_TOKENS, estimate_tokens

RULE_CATALOG: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="CL101",
        rule_name="interactive_tty_prompt_deadlock",
        family="CL1xx",
        default_severity="high",
        summary=(
            "Interactive TTY prompt call (input, getpass, click/typer/rich/questionary, readline, inquirer, "
            "prompts, @clack/prompts) invoked without an explicit --yes/--non-interactive/--no-input/--force "
            "bypass or isatty() guard."
        ),
        remediation=(
            "Guard interactive prompts behind `sys.stdin.isatty()` (or `process.stdin.isTTY`) and an explicit "
            "`--yes` / `--non-interactive` / `--no-input` flag, failing fast with exit code 2 when input is missing."
        ),
    ),
    RuleSpec(
        rule_id="CL102",
        rule_name="missing_non_interactive_escape_hatch",
        family="CL1xx",
        default_severity="medium",
        summary=(
            "Interactive CLI invokes stdin prompts but exposes no `--yes` / `--non-interactive` / `--no-input` "
            "flag and handles neither `CI` nor `NO_PROMPT` environment variables."
        ),
        remediation=(
            "Add a `--yes` / `--non-interactive` / `--no-input` CLI flag and honor `CI` / `NO_PROMPT` environment "
            "variables so AI agents and CI runners can execute the CLI deterministically without hanging."
        ),
    ),
    RuleSpec(
        rule_id="CL201",
        rule_name="non_tty_stdout_pollution",
        family="CL2xx",
        default_severity="high",
        summary=(
            "Progress bar, spinner, or raw ANSI escape (`\\x1b[`) / carriage-return (`\\r`) output "
            "(`tqdm`, `rich.Progress`, `ora`, `print`, `stdout.write`) emitted to stdout without `stderr` routing "
            "or an `isatty()` check."
        ),
        remediation=(
            "Route spinners, progress bars, and ANSI status output to `stderr` or disable them when "
            "`not sys.stdout.isatty()` (or `not process.stdout.isTTY`) so stdout remains clean and parseable."
        ),
    ),
    RuleSpec(
        rule_id="CL202",
        rule_name="missing_structured_output_contract",
        family="CL2xx",
        default_severity="medium",
        summary=(
            "CLI registers arguments or subcommands (`argparse`/`click`/`typer`/`commander`/`yargs`/`cobra`/`clap`) "
            "but exposes no machine-readable `--json` or `--format` output flag."
        ),
        remediation=(
            "Expose `--json` or `--format json` to emit deterministic machine-readable output on stdout so AI "
            "agents do not need fragile prose or table scraping."
        ),
    ),
    RuleSpec(
        rule_id="CL301",
        rule_name="doc_flag_hallucination_drift",
        family="CL3xx",
        default_severity="high",
        summary=(
            "Documented CLI `--flag` inside fenced code blocks in `README*.md`, `AGENTS.md`, `CLAUDE.md`, "
            "`SKILL.md`, or `docs/**/*.md` does not match any flag registered in source AST."
        ),
        remediation=(
            "Update the drifted `--flag` in documentation/agent files to match the real CLI source flags, or "
            "implement the missing flag in the CLI parser."
        ),
    ),
    RuleSpec(
        rule_id="CL302",
        rule_name="doc_subcommand_hallucination_drift",
        family="CL3xx",
        default_severity="high",
        summary=(
            "Documented CLI subcommand inside fenced code blocks in `README*.md`, `AGENTS.md`, `CLAUDE.md`, "
            "`SKILL.md`, or `docs/**/*.md` does not match any subcommand registered in source AST."
        ),
        remediation=(
            "Align documented subcommands in README and agent instruction files with the subcommands actually "
            "registered in CLI source code."
        ),
    ),
    RuleSpec(
        rule_id="CL401",
        rule_name="help_token_budget_bloat",
        family="CL4xx",
        default_severity="medium",
        summary=(
            "Static `--help` descriptions, epilogs, and option help strings exceed `--max-help-tokens` "
            "(default `1500` estimated tokens via `ceil(chars / 4)`)."
        ),
        remediation=(
            "Trim verbose prose and long examples out of CLI `--help` strings into dedicated docs so agents do not "
            "burn excessive context window tokens when inspecting `--help`."
        ),
    ),
    RuleSpec(
        rule_id="CL402",
        rule_name="missing_exit_code_contract",
        family="CL4xx",
        default_severity="low",
        summary=(
            "CLI defines arguments or subcommands but neither `README.md` nor CLI help text documents an explicit "
            "exit-code contract (e.g., `0` pass, `1` fail, `2` usage/error)."
        ),
        remediation=(
            "Document a deterministic exit-code table (`0`, `1`, `2`) in `README.md` (and/or CLI `--help`) so AI "
            "agents can reliably branch on command outcomes."
        ),
    ),
)

RULE_BY_ID: dict[str, RuleSpec] = {spec.rule_id: spec for spec in RULE_CATALOG}

STANDARD_GLOBAL_FLAGS: frozenset[str] = frozenset({"--help", "-h", "--version", "-V"})

NON_INTERACTIVE_FLAGS: frozenset[str] = frozenset(
    {
        "--yes",
        "-y",
        "--assume-yes",
        "--non-interactive",
        "--noninteractive",
        "--no-input",
        "--no-prompt",
        "--force",
        "-f",
        "--batch",
        "--batch-mode",
        "--unattended",
        "--auto-approve",
    }
)

STRUCTURED_OUTPUT_FLAGS: frozenset[str] = frozenset(
    {
        "--json",
        "--format",
        "--output-format",
        "--jsonl",
        "--ndjson",
        "--yaml",
        "--sarif",
        "--porcelain",
        "--machine",
        "--machine-readable",
        "--csv",
        "--raw-output",
    }
)


def _is_blocking(severity: str, fail_on: str) -> bool:
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(fail_on, 2)


def _make_finding(
    rule_id: str,
    *,
    fail_on: str,
    file_path: str,
    line: int,
    target_symbol: str,
    message: str,
    snippet: str,
    detail: str,
    confidence: str = "high",
    severity_override: str | None = None,
) -> Finding:
    spec = RULE_BY_ID[rule_id]
    sev = severity_override or spec.default_severity
    location = f"{file_path}:{line}" if line > 0 else file_path
    return Finding(
        rule_id=spec.rule_id,
        rule_name=spec.rule_name,
        family=spec.family,
        severity=sev,
        confidence=confidence,
        blocking=_is_blocking(sev, fail_on),
        file_path=file_path,
        line=line,
        location=location,
        target_symbol=target_symbol,
        message=message,
        snippet=snippet,
        detail=detail,
        remediation=spec.remediation,
    )


def evaluate_cli_surface(
    surface: RepoCliSurface,
    *,
    max_help_tokens: int = DEFAULT_MAX_HELP_TOKENS,
    fail_on: str = "medium",
) -> tuple[list[Finding], dict[str, Any]]:
    """Evaluate CL101-CL402 deterministically and return (findings, help_budget)."""
    findings: list[Finding] = []
    registered_flags: set[str] = {fl.name for fl in surface.flags}
    registered_subcommands: set[str] = {sub.name for sub in surface.subcommands}
    has_cli_surface = bool(surface.frameworks or surface.flags or surface.subcommands)

    # ------------------------------------------------------------------
    # CL101: Interactive TTY prompt deadlock
    # ------------------------------------------------------------------
    for prompt in surface.prompt_calls:
        if not (prompt.has_bypass_guard or prompt.has_tty_guard or prompt.has_env_guard):
            findings.append(
                _make_finding(
                    "CL101",
                    fail_on=fail_on,
                    file_path=prompt.file_path,
                    line=prompt.line,
                    target_symbol=prompt.call_name,
                    message=(
                        f"Unguarded interactive prompt `{prompt.call_name}` can deadlock non-interactive AI agents "
                        "when stdin is not a TTY."
                    ),
                    snippet=prompt.snippet,
                    detail="No enclosing --yes/--non-interactive/--no-input/--force bypass or isatty() guard found.",
                )
            )

    # ------------------------------------------------------------------
    # CL102: Missing non-interactive escape hatch
    # ------------------------------------------------------------------
    if surface.prompt_calls:
        has_escape_flag = bool(registered_flags & NON_INTERACTIVE_FLAGS)
        if not has_escape_flag and not surface.has_non_interactive_env:
            first_prompt = surface.prompt_calls[0]
            findings.append(
                _make_finding(
                    "CL102",
                    fail_on=fail_on,
                    file_path=first_prompt.file_path,
                    line=first_prompt.line,
                    target_symbol=surface.binary_names[0] if surface.binary_names else first_prompt.file_path,
                    message=(
                        f"Interactive CLI invokes {len(surface.prompt_calls)} prompt call(s) without exposing "
                        "`--yes`/`--non-interactive`/`--no-input` or checking `CI`/`NO_PROMPT` env vars."
                    ),
                    snippet=first_prompt.snippet,
                    detail=(
                        f"Registered flags ({len(registered_flags)}): "
                        + (", ".join(sorted(registered_flags)[:12]) if registered_flags else "none")
                    ),
                )
            )

    # ------------------------------------------------------------------
    # CL201: Non-TTY stdout pollution
    # ------------------------------------------------------------------
    for hit in surface.stdout_pollution:
        findings.append(
            _make_finding(
                "CL201",
                fail_on=fail_on,
                file_path=hit.file_path,
                line=hit.line,
                target_symbol=hit.kind,
                message=(
                    f"Non-TTY stdout pollution (`{hit.kind}`) written without `stderr` routing or an `isatty()` check."
                ),
                snippet=hit.snippet,
                detail="ANSI escapes, carriage returns, spinners, or progress bars on stdout corrupt agent parsing.",
            )
        )

    # ------------------------------------------------------------------
    # CL202: Missing structured machine-readable output contract
    # ------------------------------------------------------------------
    if has_cli_surface and (registered_flags or registered_subcommands):
        has_structured = bool(registered_flags & STRUCTURED_OUTPUT_FLAGS)
        if not has_structured:
            anchor_file = (
                surface.flags[0].file_path
                if surface.flags
                else surface.subcommands[0].file_path
            )
            anchor_line = surface.flags[0].line if surface.flags else surface.subcommands[0].line
            findings.append(
                _make_finding(
                    "CL202",
                    fail_on=fail_on,
                    file_path=anchor_file,
                    line=anchor_line,
                    target_symbol=surface.binary_names[0] if surface.binary_names else anchor_file,
                    message=(
                        f"CLI defines {len(registered_flags)} flag(s) and {len(registered_subcommands)} subcommand(s) "
                        "but exposes no `--json` or `--format` machine-readable output flag."
                    ),
                    snippet=f"frameworks={','.join(surface.frameworks) or 'detected'}",
                    detail=(
                        "Registered flags: "
                        + (", ".join(sorted(registered_flags)[:16]) if registered_flags else "none")
                    ),
                )
            )

    # ------------------------------------------------------------------
    # CL301 & CL302: Code-to-doc flag & subcommand hallucination drift
    # ------------------------------------------------------------------
    seen_flag_drift: set[tuple[str, int, str]] = set()
    seen_sub_drift: set[tuple[str, int, str]] = set()

    for inv in surface.doc_invocations:
        # CL302: Subcommand drift (when source defines subcommands)
        if registered_subcommands and inv.subcommand is not None:
            if inv.subcommand not in registered_subcommands:
                key = (inv.doc_path, inv.line, inv.subcommand)
                if key not in seen_sub_drift:
                    seen_sub_drift.add(key)
                    findings.append(
                        _make_finding(
                            "CL302",
                            fail_on=fail_on,
                            file_path=inv.doc_path,
                            line=inv.line,
                            target_symbol=f"{inv.binary} {inv.subcommand}",
                            message=(
                                f"Documented subcommand `{inv.subcommand}` for `{inv.binary}` does not exist in "
                                "registered source subcommands."
                            ),
                            snippet=inv.raw_command,
                            detail="Registered subcommands: " + ", ".join(sorted(registered_subcommands)),
                        )
                    )

        # CL301: Flag drift (when source registers flags)
        if registered_flags:
            for doc_flag in inv.flags:
                if doc_flag in STANDARD_GLOBAL_FLAGS:
                    continue
                if doc_flag not in registered_flags:
                    key = (inv.doc_path, inv.line, doc_flag)
                    if key not in seen_flag_drift:
                        seen_flag_drift.add(key)
                        findings.append(
                            _make_finding(
                                "CL301",
                                fail_on=fail_on,
                                file_path=inv.doc_path,
                                line=inv.line,
                                target_symbol=doc_flag,
                                message=(
                                    f"Documented flag `{doc_flag}` for `{inv.binary}` is not registered in CLI source "
                                    "code."
                                ),
                                snippet=inv.raw_command,
                                detail="Registered flags: " + ", ".join(sorted(registered_flags)[:20]),
                            )
                        )

    # ------------------------------------------------------------------
    # CL401: --help static text / description token budget bloat
    # ------------------------------------------------------------------
    tokens_by_file: dict[str, int] = {}
    spans_by_file: dict[str, int] = {}
    total_help_chars = 0
    for span in surface.help_spans:
        tokens_by_file[span.file_path] = tokens_by_file.get(span.file_path, 0) + span.estimated_tokens
        spans_by_file[span.file_path] = spans_by_file.get(span.file_path, 0) + 1
        total_help_chars += len(span.text)

    # Include compact signature overhead for registered flags & subcommands
    sig_text = " ".join(sorted(registered_flags)) + " " + " ".join(sorted(registered_subcommands))
    sig_tokens = estimate_tokens(sig_text)
    total_help_tokens = sum(tokens_by_file.values()) + sig_tokens
    over_budget = total_help_tokens > max_help_tokens
    util_pct = round((total_help_tokens / max_help_tokens) * 100.0, 1) if max_help_tokens > 0 else 0.0

    file_budget_rows = [
        {
            "path": fpath,
            "help_spans": spans_by_file[fpath],
            "estimated_tokens": tok,
            "over_budget": tok > max_help_tokens,
        }
        for fpath, tok in sorted(tokens_by_file.items())
    ]

    help_budget: dict[str, Any] = {
        "estimated_help_tokens": total_help_tokens,
        "max_help_tokens": max_help_tokens,
        "utilization_pct": util_pct,
        "over_budget": over_budget,
        "help_span_count": len(surface.help_spans),
        "total_help_chars": total_help_chars,
        "files": file_budget_rows,
    }

    if over_budget:
        heaviest_file = (
            max(tokens_by_file.items(), key=lambda kv: kv[1])[0]
            if tokens_by_file
            else (surface.source_files[0].rel_path if surface.source_files else "<cli>")
        )
        heaviest_line = next(
            (sp.line for sp in surface.help_spans if sp.file_path == heaviest_file),
            1,
        )
        findings.append(
            _make_finding(
                "CL401",
                fail_on=fail_on,
                file_path=heaviest_file,
                line=heaviest_line,
                target_symbol="--help",
                message=(
                    f"Static CLI `--help` text budget is {total_help_tokens:,} estimated tokens, exceeding "
                    f"--max-help-tokens ({max_help_tokens:,})."
                ),
                snippet=f"help_spans={len(surface.help_spans)}, chars={total_help_chars:,}",
                detail=(
                    f"Estimated help tokens: {total_help_tokens:,} / {max_help_tokens:,} ({util_pct}%). "
                    "Excessive `--help` prose bloats AI agent context windows on tool discovery."
                ),
            )
        )

    # ------------------------------------------------------------------
    # CL402: Missing documented exit-code contract (low / info)
    # ------------------------------------------------------------------
    if has_cli_surface and not surface.has_exit_code_docs:
        doc_anchor = (
            surface.doc_files[0].rel_path
            if surface.doc_files
            else (surface.source_files[0].rel_path if surface.source_files else "README.md")
        )
        findings.append(
            _make_finding(
                "CL402",
                fail_on=fail_on,
                file_path=doc_anchor,
                line=1,
                target_symbol="exit-codes",
                message=(
                    "No explicit exit-code contract (e.g., `0` pass, `1` fail, `2` error) found in README/docs "
                    "or CLI `--help` text."
                ),
                snippet=f"docs_checked={len(surface.doc_files)}",
                detail="Documenting exit codes lets AI agents branch reliably without scraping error strings.",
                confidence="medium",
            )
        )

    return findings, help_budget
