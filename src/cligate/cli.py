"""CLI entrypoint implementing cligate's strict 0 / 1 / 2 exit contract."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from cligate import __version__
from cligate.errors import CligateError, InputError
from cligate.reporter import (
    render_report_html,
    render_report_json,
    render_report_markdown,
    render_report_text,
    render_rules_catalog,
    write_report_bundle,
)
from cligate.safety import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_HELP_TOKENS,
    preflight_output_dir,
    redact_text,
)
from cligate.scanner import scan_target


class _StrictArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise InputError("E_INVALID_ARGS", message)


def _ensure_utf8_stdio() -> None:
    """Enforce UTF-8 stdout/stderr cleanly on Windows without breaking in-memory test streams."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _build_parser() -> argparse.ArgumentParser:
    parser = _StrictArgumentParser(
        prog="cligate",
        description=(
            "Offline, strictly read-only, zero-dependency static gate auditing CLI tools for AI-agent readiness "
            "(exit codes: 0 pass, 1 fail, 2 error)."
        ),
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print cligate version (`cligate 0.1.0-preview.1`) and exit 0.",
    )
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser(
        "scan",
        help="Statically audit a CLI repository or source file for AI-agent readiness (read-only).",
    )
    scan_p.add_argument(
        "target",
        help="Target CLI repository directory (or single source file) to audit statically.",
    )
    scan_p.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json", "markdown", "html"),
        default="text",
        help="Stdout report format (default: text; --out always writes report.json, report.md, report.html).",
    )
    scan_p.add_argument(
        "--out",
        dest="out_dir",
        default=None,
        help="Optional brand-new output directory for create-only report.json, report.md, and report.html.",
    )
    scan_p.add_argument(
        "--max-help-tokens",
        dest="max_help_tokens",
        type=int,
        default=DEFAULT_MAX_HELP_TOKENS,
        help=f"Maximum estimated token budget for static --help text (default: {DEFAULT_MAX_HELP_TOKENS}).",
    )
    scan_p.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=("high", "medium", "low"),
        default="medium",
        help="Minimum severity that triggers exit 1 (default: medium).",
    )
    scan_p.add_argument(
        "--max-files",
        dest="max_files",
        type=int,
        default=DEFAULT_MAX_FILES,
        help=f"Maximum files inspected per scan (default: {DEFAULT_MAX_FILES}).",
    )
    scan_p.add_argument(
        "--max-file-bytes",
        dest="max_file_bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Maximum size per file in bytes (default: {DEFAULT_MAX_FILE_BYTES}).",
    )

    rules_p = sub.add_parser(
        "rules",
        help="List all deterministic cligate rules (CL101-CL402) and exit 0.",
    )
    rules_p.add_argument(
        "--format",
        dest="rules_format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Rule catalog output format (default: text).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        if args.version:
            sys.stdout.write(f"cligate {__version__}\n")
            return 0
        if args.command == "rules":
            sys.stdout.write(render_rules_catalog(args.rules_format))
            return 0
        if args.command != "scan":
            raise InputError("E_INVALID_ARGS", "Expected subcommand `scan`, `rules`, or `--version`.")

        if args.out_dir is not None:
            preflight_output_dir(args.out_dir)

        report = scan_target(
            args.target,
            fail_on=args.fail_on,
            max_help_tokens=args.max_help_tokens,
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
        )

        written: dict[str, str] | None = None
        if args.out_dir is not None:
            written = write_report_bundle(report, args.out_dir)
            report["reports_written"] = written

        fmt = args.output_format
        if fmt == "json":
            sys.stdout.write(render_report_json(report))
        elif fmt == "markdown":
            sys.stdout.write(render_report_markdown(report))
        elif fmt == "html":
            sys.stdout.write(render_report_html(report))
        else:
            sys.stdout.write(render_report_text(report, written))
        return int(report["exit_code"])
    except CligateError as exc:
        safe_msg = redact_text(exc.message, scrub_secret_tokens=True)
        sys.stderr.write(f"{exc.code}: {safe_msg}\n")
        return exc.exit_code
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code


if __name__ == "__main__":
    raise SystemExit(main())
