"""Synthetic agent-hostile CLI fixture triggering CL101, CL102, CL201, CL202, and CL401.

All domains (.invalid), tokens, and user paths below are harmless synthetic placeholders.
"""

from __future__ import annotations

import argparse
import getpass
import sys

try:
    from tqdm import tqdm  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - static fixture never executed
    def tqdm(items):  # type: ignore[no-untyped-def]
        return items


LONG_OVERVIEW = (
    "shipctl enterprise release orchestration utility for staging.shipctl.invalid and prod.shipctl.invalid. "
    "This synthetic multi-paragraph help banner intentionally repeats verbose operational prose, legacy migration "
    "notes, regional cluster checklists, deployment runbooks, canary verification steps, artifact signing rituals, "
    "and rollback escalation playbooks directly inside argparse --help text so static token budget estimation "
    "exceeds the default 1500-token threshold. "
) * 14

LONG_EPILOG = (
    "Extended synthetic compliance appendix for release.shipctl.invalid: verify change-ticket identifiers, "
    "confirm maintenance window schedules, audit synthetic staging manifests, archive build metadata, validate "
    "container digest signatures, review observability dashboard links, and coordinate handoffs across teams. "
) * 12


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shipctl",
        description=LONG_OVERVIEW,
        epilog=LONG_EPILOG,
    )
    sub = parser.add_subparsers(dest="command")

    deploy_p = sub.add_parser(
        "deploy",
        help="Deploy a release artifact to staging.shipctl.invalid or prod.shipctl.invalid with full walkthrough.",
        description=(
            "Deploys synthetic container bundles, reconciles rollout waves, waits for synthetic health probes, "
            "and streams legacy interactive prompts without machine-readable output options. "
        ) * 5,
    )
    deploy_p.add_argument(
        "--env",
        default="staging",
        help=(
            "Target deployment environment name such as staging or prod on deploy.shipctl.invalid. "
            "Must match an environment entry declared in the synthetic release manifest file. "
        ) * 4,
    )
    deploy_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview planned rollout steps without mutating synthetic cluster state on deploy.shipctl.invalid. " * 3,
    )
    deploy_p.add_argument(
        "--verbose",
        action="store_true",
        help="Emit additional human-oriented narrative logging lines during synthetic deployment execution. " * 3,
    )

    status_p = sub.add_parser(
        "status",
        help="Display synthetic rollout status summary for deploy.shipctl.invalid environments.",
    )
    status_p.add_argument(
        "--env",
        default="staging",
        help="Target environment to inspect on status.shipctl.invalid. " * 3,
    )
    return parser


def run_deploy(env_name: str) -> int:
    # CL101 + CL102: unguarded interactive prompts without --yes/--non-interactive or isatty()
    answer = input(f"Confirm deploy to {env_name} using C:\\Users\\synthetic-dev\\shipctl.cfg [y/N]: ")
    if answer.strip().lower() != "y":
        return 1
    _token = getpass.getpass("Enter synthetic token (e.g. sk-syntheticCliToken000000): ")

    # CL201: ANSI escape codes, raw carriage returns, and tqdm written to stdout without stderr/isatty
    print("\x1b[32mStarting synthetic rollout...\x1b[0m")
    for step in tqdm(["build", "push", "rollout"]):
        sys.stdout.write(f"\r[syncing] {step}...")
    print("\x1b[36mDone.\x1b[0m")
    return 0


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "deploy":
        return run_deploy(args.env)
    return 0
