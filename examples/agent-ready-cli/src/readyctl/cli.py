"""Synthetic agent-ready CLI fixture passing CL101-CL402 cleanly (exit 0)."""

from __future__ import annotations

import argparse
import json
import os
import sys


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="readyctl",
        description="Deterministic, agent-ready deployment CLI (exit codes: 0 pass, 1 fail, 2 error).",
    )
    parser.add_argument("--version", action="store_true", help="Print version and exit 0.")
    sub = parser.add_subparsers(dest="command")

    deploy_p = sub.add_parser("deploy", help="Deploy a synthetic build to an environment.")
    deploy_p.add_argument("--env", default="staging", help="Target environment (staging|prod).")
    deploy_p.add_argument("--yes", "-y", action="store_true", help="Skip interactive confirmation.")
    deploy_p.add_argument("--non-interactive", action="store_true", help="Fail fast if confirmation is needed.")
    deploy_p.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout.")
    deploy_p.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")

    status_p = sub.add_parser("status", help="Inspect synthetic deployment status.")
    status_p.add_argument("--env", default="staging", help="Target environment.")
    status_p.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    status_p.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout.")
    return parser


def run_deploy(args: argparse.Namespace) -> int:
    # Guarded interactive prompt: bypassed via --yes/--non-interactive/CI and gated on isatty()
    if not args.yes and not args.non_interactive and not os.environ.get("CI"):
        if not sys.stdin.isatty():
            sys.stderr.write("E_NON_INTERACTIVE: pass --yes in non-TTY environments.\n")
            return 2
        reply = input(f"Deploy to {args.env}? [y/N]: ")
        if reply.strip().lower() != "y":
            return 1

    # Progress routed to stderr and gated on stderr TTY
    if sys.stderr.isatty():
        print("\x1b[32mDeploying...\x1b[0m", file=sys.stderr)

    payload = {"status": "ok", "env": args.env, "endpoint": "deploy.readyctl.invalid"}
    if args.json or args.format == "json":
        sys.stdout.write(json.dumps(payload) + "\n")
    else:
        sys.stdout.write(f"ok: deployed {args.env}\n")
    return 0


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.version:
        sys.stdout.write("readyctl 0.1.0\n")
        return 0
    if args.command == "deploy":
        return run_deploy(args)
    return 0
