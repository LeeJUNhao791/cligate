"""End-to-end offline read-only scanner orchestrating repo discovery, static CLI parsing, and CL101-CL402 rules."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any

from cligate import __version__
from cligate.errors import InputError
from cligate.models import SEVERITY_RANK
from cligate.parser import analyze_repo_surface
from cligate.rules import evaluate_cli_surface
from cligate.safety import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_HELP_TOKENS,
    DEFAULT_MAX_TOTAL_BYTES,
    collect_repo_inputs,
    format_display_path,
    redact_data,
)


def scan_target(
    raw_target: str | Path,
    *,
    fail_on: str = "medium",
    max_help_tokens: int = DEFAULT_MAX_HELP_TOKENS,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> dict[str, Any]:
    """Run cligate offline static readiness audit on a CLI repository directory or source file."""
    if fail_on not in SEVERITY_RANK:
        raise InputError(
            "E_INVALID_ARGS",
            f"Unsupported --fail-on value `{fail_on}`. Choose from: high, medium, low.",
        )
    if max_help_tokens <= 0:
        raise InputError(
            "E_INVALID_ARGS",
            f"--max-help-tokens must be positive, got {max_help_tokens}.",
        )

    t0 = time.perf_counter()
    target_path, target_kind, manifests, source_files, doc_files, bytes_read = collect_repo_inputs(
        raw_target,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )

    surface = analyze_repo_surface(target_path, manifests, source_files, doc_files)
    findings, help_budget = evaluate_cli_surface(
        surface,
        max_help_tokens=max_help_tokens,
        fail_on=fail_on,
    )

    findings.sort(
        key=lambda f: (
            f.file_path,
            f.line,
            -SEVERITY_RANK.get(f.severity, 0),
            f.rule_id,
            f.target_symbol,
        )
    )

    counts_by_rule: dict[str, int] = {}
    counts_by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    blocking_count = 0
    for item in findings:
        counts_by_rule[item.rule_id] = counts_by_rule.get(item.rule_id, 0) + 1
        counts_by_severity[item.severity] = counts_by_severity.get(item.severity, 0) + 1
        if item.blocking:
            blocking_count += 1

    fingerprints: list[dict[str, Any]] = []
    for rel, (_, digest, size_b) in sorted(manifests.items()):
        fingerprints.append({"kind": "manifest", "path": format_display_path(rel), "size_bytes": size_b, "sha256": digest})
    for sf in source_files:
        fingerprints.append(
            {"kind": sf.language, "path": format_display_path(sf.rel_path), "size_bytes": sf.size_bytes, "sha256": sf.sha256}
        )
    for df in doc_files:
        fingerprints.append(
            {"kind": df.doc_kind, "path": format_display_path(df.rel_path), "size_bytes": df.size_bytes, "sha256": df.sha256}
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    status = "fail" if blocking_count > 0 else "pass"
    exit_code = 1 if blocking_count > 0 else 0

    unique_flags = sorted({fl.name for fl in surface.flags})
    unique_subcommands = sorted({sub.name for sub in surface.subcommands})

    report: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": "cligate",
        "cligate_version": __version__,
        "target": format_display_path(target_path),
        "target_kind": target_kind,
        "fail_on": fail_on,
        "max_help_tokens": max_help_tokens,
        "status": status,
        "exit_code": exit_code,
        "elapsed_ms": elapsed_ms,
        "cli_surface": {
            "binary_names": list(surface.binary_names),
            "frameworks": list(surface.frameworks),
            "flags_count": len(unique_flags),
            "subcommands_count": len(unique_subcommands),
            "flags": unique_flags,
            "subcommands": unique_subcommands,
            "doc_invocations_checked": len(surface.doc_invocations),
            "has_non_interactive_env": surface.has_non_interactive_env,
            "has_exit_code_docs": surface.has_exit_code_docs,
        },
        "stats": {
            "source_files_scanned": len(source_files),
            "doc_files_scanned": len(doc_files),
            "manifests_scanned": len(manifests),
            "flags_discovered": len(unique_flags),
            "subcommands_discovered": len(unique_subcommands),
            "doc_invocations_checked": len(surface.doc_invocations),
            "bytes_read": bytes_read,
        },
        "summary": {
            "finding_count": len(findings),
            "blocking_count": blocking_count,
            "counts_by_severity": counts_by_severity,
            "counts_by_rule": dict(sorted(counts_by_rule.items())),
        },
        "help_budget": help_budget,
        "input_fingerprints": fingerprints,
        "findings": [f.to_dict() for f in findings],
    }
    return redact_data(report, scrub_secret_tokens=True)
