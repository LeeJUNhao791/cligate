"""Unit tests for CL1xx (interactive TTY deadlocks) and CL2xx (stdout pollution & structured output)."""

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


class TestRulesCL1AndCL2(unittest.TestCase):
    def test_cl101_and_cl102_unguarded_python_input_and_getpass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "pyproject.toml": '[project]\nname="mytool"\n[project.scripts]\nmytool="cli:main"\n',
                    "cli.py": (
                        "import argparse, getpass\n"
                        "def main():\n"
                        "    p = argparse.ArgumentParser(prog='mytool')\n"
                        "    p.add_argument('--json', action='store_true')\n"
                        "    p.parse_args()\n"
                        "    name = input('Name: ')\n"
                        "    pw = getpass.getpass('Token: ')\n"
                    ),
                    "README.md": "# mytool\nExit codes: 0 ok, 1 fail.\n",
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 1)
            counts = rep["summary"]["counts_by_rule"]
            self.assertEqual(counts.get("CL101"), 2)
            self.assertEqual(counts.get("CL102"), 1)

    def test_cl101_guarded_by_yes_flag_and_isatty_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "pyproject.toml": '[project]\nname="safecli"\n[project.scripts]\nsafecli="cli:main"\n',
                    "cli.py": (
                        "import argparse, sys\n"
                        "def main():\n"
                        "    p = argparse.ArgumentParser(prog='safecli')\n"
                        "    p.add_argument('--yes', action='store_true')\n"
                        "    p.add_argument('--json', action='store_true')\n"
                        "    args = p.parse_args()\n"
                        "    if not args.yes and sys.stdin.isatty():\n"
                        "        input('Continue? ')\n"
                    ),
                    "README.md": "# safecli\nExit codes: `0` pass, `1` fail.\n",
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 0)
            self.assertNotIn("CL101", rep["summary"]["counts_by_rule"])
            self.assertNotIn("CL102", rep["summary"]["counts_by_rule"])

    def test_cl101_early_return_guard_and_ci_env_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "cli.py": (
                        "import argparse, os, sys\n"
                        "def confirm(args):\n"
                        "    if os.environ.get('CI') or not sys.stdin.isatty():\n"
                        "        return True\n"
                        "    return input('Proceed? ') == 'y'\n"
                        "def main():\n"
                        "    p = argparse.ArgumentParser(prog='envcli')\n"
                        "    p.add_argument('--format', default='json')\n"
                        "    args = p.parse_args()\n"
                        "    confirm(args)\n"
                    ),
                    "README.md": "# envcli\nExit codes: 0 pass, 1 fail.\n",
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 0)
            self.assertEqual(rep["summary"]["finding_count"], 0)

    def test_cl101_detects_click_typer_rich_questionary_prompts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "cli.py": (
                        "import click, typer, questionary\n"
                        "from rich.prompt import Prompt, Confirm\n"
                        "@click.command()\n"
                        "@click.option('--json', is_flag=True)\n"
                        "def main(json):\n"
                        "    click.prompt('Env')\n"
                        "    typer.confirm('Deploy?')\n"
                        "    Prompt.ask('Region')\n"
                        "    Confirm.ask('Sure?')\n"
                        "    questionary.select('Pick', choices=['a']).ask()\n"
                    ),
                    "README.md": "# multi\nExit codes: 0 ok, 1 fail.\n",
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 1)
            self.assertGreaterEqual(rep["summary"]["counts_by_rule"].get("CL101", 0), 5)

    def test_cl102_triggers_when_tty_guard_exists_without_escape_hatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "cli.py": (
                        "import argparse, sys\n"
                        "def main():\n"
                        "    p = argparse.ArgumentParser(prog='ttyonly')\n"
                        "    p.add_argument('--json', action='store_true')\n"
                        "    p.parse_args()\n"
                        "    if sys.stdin.isatty():\n"
                        "        input('Confirm: ')\n"
                    ),
                    "README.md": "# ttyonly\nExit codes: 0 ok, 1 fail.\n",
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 1)
            self.assertNotIn("CL101", rep["summary"]["counts_by_rule"])
            self.assertEqual(rep["summary"]["counts_by_rule"].get("CL102"), 1)

    def test_cl201_detects_ansi_cr_tqdm_and_rich_progress_on_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "cli.py": (
                        "import argparse, sys\n"
                        "from tqdm import tqdm\n"
                        "from rich.progress import Progress\n"
                        "def main():\n"
                        "    p = argparse.ArgumentParser(prog='noisy')\n"
                        "    p.add_argument('--json', action='store_true')\n"
                        "    p.parse_args()\n"
                        "    print('\\x1b[31mError\\x1b[0m')\n"
                        "    sys.stdout.write('\\r50%')\n"
                        "    for _ in tqdm(range(3)): pass\n"
                        "    with Progress() as prog: pass\n"
                    ),
                    "README.md": "# noisy\nExit codes: 0 ok, 1 fail.\n",
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 1)
            self.assertEqual(rep["summary"]["counts_by_rule"].get("CL201"), 4)

    def test_cl201_allows_stderr_routing_and_isatty_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "cli.py": (
                        "import argparse, sys\n"
                        "from tqdm import tqdm\n"
                        "from rich.console import Console\n"
                        "from rich.progress import Progress\n"
                        "def main():\n"
                        "    p = argparse.ArgumentParser(prog='cleanout')\n"
                        "    p.add_argument('--json', action='store_true')\n"
                        "    p.parse_args()\n"
                        "    print('\\x1b[32mOK\\x1b[0m', file=sys.stderr)\n"
                        "    if sys.stdout.isatty():\n"
                        "        sys.stdout.write('\\r100%')\n"
                        "    for _ in tqdm(range(3), file=sys.stderr): pass\n"
                        "    for _ in tqdm(range(3), disable=not sys.stdout.isatty()): pass\n"
                        "    with Progress(console=Console(stderr=True)) as prog: pass\n"
                    ),
                    "README.md": "# cleanout\nExit codes: 0 ok, 1 fail.\n",
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 0)
            self.assertNotIn("CL201", rep["summary"]["counts_by_rule"])

    def test_cl202_triggers_when_no_structured_output_flag_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "cli.py": (
                        "import argparse\n"
                        "def main():\n"
                        "    p = argparse.ArgumentParser(prog='plaincli')\n"
                        "    p.add_argument('--verbose', action='store_true')\n"
                        "    p.parse_args()\n"
                    ),
                    "README.md": "# plaincli\nExit codes: 0 ok, 1 fail.\n",
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 1)
            self.assertEqual(rep["summary"]["counts_by_rule"].get("CL202"), 1)

    def test_cl202_passes_with_format_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "cli.py": (
                        "import argparse\n"
                        "def main():\n"
                        "    p = argparse.ArgumentParser(prog='fmtcli')\n"
                        "    p.add_argument('--format', choices=('text', 'json'), default='text')\n"
                        "    p.parse_args()\n"
                    ),
                    "README.md": "# fmtcli\nExit codes: 0 ok, 1 fail.\n",
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 0)
            self.assertNotIn("CL202", rep["summary"]["counts_by_rule"])


if __name__ == "__main__":
    unittest.main()
