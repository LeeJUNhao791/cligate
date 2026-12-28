"""Unit tests for multi-language static CLI parsers (Typer, JS/TS commander/yargs/clack/ora, Go cobra, Rust clap)."""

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


class TestMultiLanguageParsers(unittest.TestCase):
    def test_typer_ast_extracts_subcommands_options_and_detects_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "pyproject.toml": '[project]\nname="typcli"\n[project.scripts]\ntypcli="cli:app"\n',
                    "cli.py": (
                        "import typer\n"
                        "app = typer.Typer(help='Typer CLI')\n"
                        "@app.command()\n"
                        "def build(target: str = typer.Option('all', '--target', '-t'), json: bool = typer.Option(False, '--json')):\n"
                        "    pass\n"
                    ),
                    "README.md": (
                        "# typcli\n"
                        "```bash\n"
                        "typcli build --target web --json\n"
                        "typcli build --fake-flag\n"
                        "typcli nuke\n"
                        "```\n"
                        "Exit codes: 0 pass, 1 fail.\n"
                    ),
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 1)
            self.assertIn("typer", rep["cli_surface"]["frameworks"])
            self.assertIn("build", rep["cli_surface"]["subcommands"])
            self.assertIn("--target", rep["cli_surface"]["flags"])
            self.assertEqual(rep["summary"]["counts_by_rule"].get("CL301"), 1)
            self.assertEqual(rep["summary"]["counts_by_rule"].get("CL302"), 1)

    def test_js_commander_inquirer_ora_and_doc_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "package.json": '{"name": "jscli", "bin": {"jscli": "./bin/cli.js"}}\n',
                    "bin/cli.js": (
                        "import { Command } from 'commander';\n"
                        "import inquirer from 'inquirer';\n"
                        "import ora from 'ora';\n"
                        "const program = new Command();\n"
                        "program.name('jscli').description('JS CLI');\n"
                        "program.command('publish').option('--tag <tag>', 'Release tag');\n"
                        "const spinner = ora('Publishing...').start();\n"
                        "const ans = await inquirer.prompt([{ name: 'ok', type: 'confirm' }]);\n"
                        "console.log('\\x1b[32mDone\\x1b[0m');\n"
                    ),
                    "README.md": (
                        "# jscli\n"
                        "```bash\n"
                        "jscli publish --tag latest --dry-run\n"
                        "jscli unpublish\n"
                        "```\n"
                        "Exit codes: 0 pass, 1 fail.\n"
                    ),
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 1)
            counts = rep["summary"]["counts_by_rule"]
            self.assertEqual(counts.get("CL101"), 1)
            self.assertEqual(counts.get("CL102"), 1)
            self.assertEqual(counts.get("CL201"), 2)  # ora + console.log ANSI
            self.assertEqual(counts.get("CL202"), 1)  # no --json/--format
            self.assertEqual(counts.get("CL301"), 1)  # --dry-run
            self.assertEqual(counts.get("CL302"), 1)  # unpublish

    def test_ts_clack_prompts_and_readline_guarded_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "package.json": '{"name": "@scope/tscli", "bin": "./dist/cli.js"}\n',
                    "src/cli.ts": (
                        "import { Command } from 'commander';\n"
                        "import * as clack from '@clack/prompts';\n"
                        "const program = new Command();\n"
                        "program.option('--yes', 'Skip prompt').option('--json', 'JSON output');\n"
                        "if (!opts.yes && process.stdin.isTTY && !process.env.CI) {\n"
                        "  await clack.confirm({ message: 'Continue?' });\n"
                        "}\n"
                        "if (process.stdout.isTTY) { console.log('\\x1b[32mOK\\x1b[0m'); }\n"
                    ),
                    "README.md": (
                        "# tscli\n"
                        "```bash\n"
                        "tscli --yes --json\n"
                        "```\n"
                        "Exit codes: 0 pass, 1 fail.\n"
                    ),
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 0)
            self.assertEqual(rep["summary"]["finding_count"], 0)

    def test_ts_unguarded_clack_prompts_and_prompts_lib_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "package.json": '{"name": "promptcli"}\n',
                    "src/cli.ts": (
                        "import { text } from '@clack/prompts';\n"
                        "import prompts from 'prompts';\n"
                        "const a = await text({ message: 'Name?' });\n"
                        "const b = await prompts({ type: 'text', name: 'x' });\n"
                    ),
                    "README.md": "# promptcli\nExit codes: 0 pass, 1 fail.\n",
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 1)
            self.assertEqual(rep["summary"]["counts_by_rule"].get("CL101"), 2)

    def test_go_cobra_flags_subcommands_and_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "go.mod": "module example.invalid/acme/gocli\n\ngo 1.22\n",
                    "cmd/root.go": (
                        'package cmd\n'
                        'import "github.com/spf13/cobra"\n'
                        'var rootCmd = &cobra.Command{Use: "gocli", Short: "Go CLI"}\n'
                        'var lintCmd = &cobra.Command{Use: "lint", Short: "Run lint"}\n'
                        'func init() {\n'
                        '    rootCmd.PersistentFlags().BoolP("json", "j", false, "JSON output")\n'
                        '    lintCmd.Flags().StringVarP(&cfg, "config", "c", "", "Config path")\n'
                        '}\n'
                    ),
                    "README.md": (
                        "# gocli\n"
                        "```bash\n"
                        "gocli lint --config app.yaml --json\n"
                        "gocli lint --unknown-go-flag\n"
                        "gocli nonexistent\n"
                        "```\n"
                        "Exit codes: 0 pass, 1 fail.\n"
                    ),
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 1)
            self.assertIn("cobra", rep["cli_surface"]["frameworks"])
            self.assertIn("--json", rep["cli_surface"]["flags"])
            self.assertIn("--config", rep["cli_surface"]["flags"])
            self.assertIn("lint", rep["cli_surface"]["subcommands"])
            self.assertEqual(rep["summary"]["counts_by_rule"].get("CL301"), 1)
            self.assertEqual(rep["summary"]["counts_by_rule"].get("CL302"), 1)

    def test_rust_clap_derive_flags_subcommands_and_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _write_repo(
                Path(tmp),
                {
                    "Cargo.toml": '[package]\nname = "rscli"\nversion = "0.1.0"\n',
                    "src/main.rs": (
                        "use clap::{Parser, Subcommand};\n"
                        "#[derive(Parser)]\n"
                        "struct Cli {\n"
                        "    #[arg(long, short)]\n"
                        "    json: bool,\n"
                        "    #[arg(long = \"config\")]\n"
                        "    cfg: String,\n"
                        "}\n"
                        "#[derive(Subcommand)]\n"
                        "enum Commands {\n"
                        "    CheckFiles,\n"
                        "}\n"
                    ),
                    "README.md": (
                        "# rscli\n"
                        "```bash\n"
                        "rscli check-files --config a.toml --json\n"
                        "rscli check-files --bad-rust-flag\n"
                        "rscli bad-subcmd\n"
                        "```\n"
                        "Exit codes: 0 pass, 1 fail.\n"
                    ),
                },
            )
            rep = scan_target(repo)
            self.assertEqual(rep["exit_code"], 1)
            self.assertIn("clap", rep["cli_surface"]["frameworks"])
            self.assertIn("check-files", rep["cli_surface"]["subcommands"])
            self.assertIn("--json", rep["cli_surface"]["flags"])
            self.assertIn("--config", rep["cli_surface"]["flags"])
            self.assertEqual(rep["summary"]["counts_by_rule"].get("CL301"), 1)
            self.assertEqual(rep["summary"]["counts_by_rule"].get("CL302"), 1)


if __name__ == "__main__":
    unittest.main()
