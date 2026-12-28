"""Unit tests for CL3xx (code-to-doc flag/subcommand drift) and CL4xx (--help budget & exit-code contract)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from cligate.scanner import scan_target


def _write_repo(root: Path, files: dict[str, str]) -> Path:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
    return root


class TestRulesCL3AndCL4(unittest.TestCase):
    def test_cl301_and_cl302_catch_drifted_flags_and_subcommands_across_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "pyproject.toml": '[project]\nname="deployr"\n[project.scripts]\ndeployr="cli:main"\n',
                    "cli.py": (
                        "import argparse\n"
                        "def main():\n"
                        "    p = argparse.ArgumentParser(prog='deployr')\n"
                        "    sub = p.add_subparsers(dest='cmd')\n"
                        "    s = sub.add_parser('apply')\n"
                        "    s.add_argument('--env', default='dev')\n"
                        "    s.add_argument('--json', action='store_true')\n"
                    ),
                    "README.md": (
                        "# deployr\n\n"
                        "```bash\n"
                        "deployr apply --env prod --json --ghost-flag\n"
                        "deployr destroy --env prod\n"
                        "```\n\n"
                        "Exit codes: 0 pass, 1 fail.\n"
                    ),
                    "AGENTS.md": (
                        "# Agents\n"
                        "```sh\n"
                        "deployr apply --silent-mode\n"
                        "```\n"
                    ),
                    "SKILL.md": (
                        "# Skill\n"
                        "```bash\n"
                        "deployr sync --json\n"
                        "```\n"
                    ),
                    "docs/guide.md": (
                        "# Guide\n"
                        "```bash\n"
                        "deployr apply --legacy-opt\n"
                        "```\n"
                    ),
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 1)
            counts = rep["summary"]["counts_by_rule"]
            self.assertEqual(counts.get("CL301"), 3)  # --ghost-flag, --silent-mode, --legacy-opt
            self.assertEqual(counts.get("CL302"), 2)  # destroy, sync

    def test_cl301_ignores_standard_global_flags_and_handles_boolean_optional(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "pyproject.toml": '[project]\nname="boolcli"\n[project.scripts]\nboolcli="cli:main"\n',
                    "cli.py": (
                        "import argparse\n"
                        "def main():\n"
                        "    p = argparse.ArgumentParser(prog='boolcli')\n"
                        "    p.add_argument('--color', action=argparse.BooleanOptionalAction)\n"
                        "    p.add_argument('--json', action='store_true')\n"
                    ),
                    "README.md": (
                        "# boolcli\n"
                        "```bash\n"
                        "boolcli --help\n"
                        "boolcli -h\n"
                        "boolcli --version\n"
                        "boolcli -V\n"
                        "boolcli --no-color --json\n"
                        "```\n"
                        "Exit codes: 0 pass, 1 fail.\n"
                    ),
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 0)
            self.assertEqual(rep["summary"]["finding_count"], 0)

    def test_cl301_handles_python_dash_m_invocations_and_line_continuations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "pyproject.toml": '[project]\nname="modcli"\n[project.scripts]\nmodcli="modcli.cli:main"\n',
                    "src/modcli/cli.py": (
                        "import argparse\n"
                        "def main():\n"
                        "    p = argparse.ArgumentParser(prog='modcli')\n"
                        "    sub = p.add_subparsers(dest='cmd')\n"
                        "    s = sub.add_parser('check')\n"
                        "    s.add_argument('--json', action='store_true')\n"
                    ),
                    "README.md": (
                        "# modcli\n"
                        "```bash\n"
                        "PYTHONPATH=src python -B -m modcli check \\\n"
                        "  --json --nonexistent-flag\n"
                        "```\n"
                        "Exit codes: 0 pass, 1 fail.\n"
                    ),
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 1)
            self.assertEqual(rep["summary"]["counts_by_rule"].get("CL301"), 1)
            self.assertNotIn("CL302", rep["summary"]["counts_by_rule"])

    def test_cl301_handles_click_boolean_flag_pair_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "pyproject.toml": '[project]\nname="clkcli"\n[project.scripts]\nclkcli="cli:cli"\n',
                    "cli.py": (
                        "import click\n"
                        "@click.group()\n"
                        "def cli(): pass\n"
                        "@cli.command()\n"
                        "@click.option('--cache/--no-cache', default=True)\n"
                        "@click.option('--json', is_flag=True)\n"
                        "def run(cache, json): pass\n"
                    ),
                    "README.md": (
                        "# clkcli\n"
                        "```bash\n"
                        "clkcli run --no-cache --json\n"
                        "```\n"
                        "Exit codes: 0 pass, 1 fail.\n"
                    ),
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 0)
            self.assertEqual(rep["summary"]["finding_count"], 0)

    def test_cl401_help_token_budget_bloat_and_configurable_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            verbose_text = "Extremely verbose synthetic CLI help prose explaining historical context. " * 120
            repo = _write_repo(
                Path(tmp),
                {
                    "cli.py": (
                        "import argparse\n"
                        "def main():\n"
                        f"    p = argparse.ArgumentParser(prog='chatty', description={verbose_text!r})\n"
                        "    p.add_argument('--json', action='store_true', help='Emit JSON.')\n"
                    ),
                    "README.md": "# chatty\nExit codes: 0 pass, 1 fail.\n",
                },
            )
            rep_fail = scan_target(repo, max_help_tokens=1500)
            self.assertEqual(rep_fail["exit_code"], 1)
            self.assertEqual(rep_fail["summary"]["counts_by_rule"].get("CL401"), 1)
            self.assertTrue(rep_fail["help_budget"]["over_budget"])

            # Configurable via --max-help-tokens
            rep_raised = scan_target(repo, max_help_tokens=5000)
            self.assertEqual(rep_raised["exit_code"], 0)
            self.assertNotIn("CL401", rep_raised["summary"]["counts_by_rule"])

            # Configurable via --fail-on high (medium becomes non-blocking review item)
            rep_high = scan_target(repo, max_help_tokens=1500, fail_on="high")
            self.assertEqual(rep_high["exit_code"], 0)
            self.assertEqual(rep_high["summary"]["counts_by_rule"].get("CL401"), 1)
            self.assertEqual(rep_high["summary"]["blocking_count"], 0)

    def test_cl402_missing_exit_code_contract_is_low_non_blocking_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "cli.py": (
                        "import argparse\n"
                        "def main():\n"
                        "    p = argparse.ArgumentParser(prog='noexit')\n"
                        "    p.add_argument('--json', action='store_true')\n"
                    ),
                    "README.md": "# noexit\nA small tool.\n",
                },
            )
            rep_med = scan_target(repo, fail_on="medium")
            self.assertEqual(rep_med["exit_code"], 0)
            self.assertEqual(rep_med["summary"]["counts_by_rule"].get("CL402"), 1)
            self.assertEqual(rep_med["summary"]["blocking_count"], 0)

            rep_low = scan_target(repo, fail_on="low")
            self.assertEqual(rep_low["exit_code"], 1)
            self.assertEqual(rep_low["summary"]["blocking_count"], 1)


if __name__ == "__main__":
    unittest.main()
