"""Unit tests for CLI exit codes (0/1/2), reports, CSP HTML, redaction, symlink/traversal guards, and self-scan."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from cligate import __version__
from cligate.cli import main as cli_main
from cligate.reporter import CSP_POLICY
from cligate.safety import redact_text

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        code = cli_main(argv)
    return code, out_buf.getvalue(), err_buf.getvalue()


class TestCliReportsAndSafety(unittest.TestCase):
    def test_version_prints_preview_version_and_exits_0(self) -> None:
        code, out, err = _run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"cligate {__version__}")
        self.assertEqual(out.strip(), "cligate 0.1.0-preview.1")
        self.assertEqual(err, "")

    def test_rules_subcommand_formats(self) -> None:
        for fmt in ("text", "json", "markdown"):
            code, out, err = _run_cli(["rules", "--format", fmt])
            self.assertEqual(code, 0, msg=f"rules --format {fmt} failed: {err}")
            for rid in ("CL101", "CL102", "CL201", "CL202", "CL301", "CL302", "CL401", "CL402"):
                self.assertIn(rid, out)

    def test_invalid_args_and_missing_target_exit_2(self) -> None:
        code_no_cmd, _, err_no_cmd = _run_cli([])
        self.assertEqual(code_no_cmd, 2)
        self.assertIn("E_INVALID_ARGS", err_no_cmd)

        code_bad_flag, _, err_bad_flag = _run_cli(["scan", "--unknown-flag"])
        self.assertEqual(code_bad_flag, 2)
        self.assertIn("E_INVALID_ARGS", err_bad_flag)

        code_missing, _, err_missing = _run_cli(["scan", "definitely_does_not_exist_xyz_999"])
        self.assertEqual(code_missing, 2)
        self.assertIn("E_PATH_NOT_FOUND", err_missing)

    def test_path_traversal_rejected_with_exit_2(self) -> None:
        code, _, err = _run_cli(["scan", "../outside_dir"])
        self.assertEqual(code, 2)
        self.assertIn("E_PATH_TRAVERSAL", err)

        code_out, _, err_out = _run_cli(["scan", str(REPO_ROOT / "examples" / "agent-ready-cli"), "--out", "../escape"])
        self.assertEqual(code_out, 2)
        self.assertIn("E_PATH_TRAVERSAL", err_out)

    def test_create_only_out_dir_refuses_existing_path_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "existing-report"
            out_dir.mkdir()
            code, _, err = _run_cli(
                ["scan", str(REPO_ROOT / "examples" / "agent-ready-cli"), "--out", str(out_dir)]
            )
            self.assertEqual(code, 2)
            self.assertIn("E_OUTPUT_EXISTS", err)

    def test_symlink_rejected_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_file = base / "real.py"
            real_file.write_text("print('ok')\n", encoding="utf-8")
            repo = base / "repo"
            repo.mkdir()
            link_path = repo / "linked.py"
            try:
                os.symlink(real_file, link_path)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation requires elevated privileges in this environment")
            code, _, err = _run_cli(["scan", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("E_SYMLINK_REJECTED", err)

    def test_oversized_file_and_max_files_rejected_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "big.py").write_text("x = 'a' * 10\n" * 50, encoding="utf-8")
            code, _, err = _run_cli(["scan", str(repo), "--max-file-bytes", "64"])
            self.assertEqual(code, 2)
            self.assertIn("E_FILE_TOO_LARGE", err)

            (repo / "a.py").write_text("a = 1\n", encoding="utf-8")
            (repo / "b.py").write_text("b = 2\n", encoding="utf-8")
            code2, _, err2 = _run_cli(["scan", str(repo), "--max-files", "1"])
            self.assertEqual(code2, 2)
            self.assertIn("E_TOO_MANY_FILES", err2)

    def test_redaction_covers_all_os_home_paths_secrets_and_bidi_unicode(self) -> None:
        raw = (
            "Win=C:\\Users\\alice\\proj "
            "Mix=D:/Users/bob/app "
            "Mac=/Users/carol/dev "
            "Lin=/home/dave/src "
            "Uri=file:///C:/Users/eve/key.txt "
            "S1=sk-abc123456789 "
            "S2=ghp_abc123456789 "
            "S3=github_pat_abc123456789 "
            "S4=AKIA1234567890AB "
            "S5=ASIA1234567890AB "
            "S6=AIzaSySyntheticKey1234 "
            "S7=hf_syntheticToken12345 "
            "S8=xoxb-123456-abcdef "
            "S9=glpat-abcdef123456 "
            "S10=Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345 "
            "BiDi=hi\u202eworld\u200b!"
        )
        redacted = redact_text(raw)
        for forbidden in (
            "alice",
            "bob",
            "carol",
            "dave",
            "eve",
            "sk-abc123456789",
            "ghp_abc123456789",
            "github_pat_abc123456789",
            "AKIA1234567890AB",
            "ASIA1234567890AB",
            "AIzaSySyntheticKey1234",
            "hf_syntheticToken12345",
            "xoxb-123456-abcdef",
            "glpat-abcdef123456",
            "eyJhbGciOiJIUzI1NiJ9",
            "\u202e",
            "\u200b",
        ):
            self.assertNotIn(forbidden, redacted, msg=f"Failed to redact `{forbidden}`")
        self.assertIn("<USER_HOME>", redacted)
        self.assertIn("<REDACTED_SECRET>", redacted)
        self.assertIn("<U+202E>", redacted)
        self.assertIn("<U+200B>", redacted)

    def test_zero_script_csp_html_and_xss_escaping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "xssrepo"
            repo.mkdir()
            (repo / "cli.py").write_text(
                "import argparse\n"
                "def main():\n"
                "    p = argparse.ArgumentParser(prog='xsscli')\n"
                "    p.add_argument('--ok', action='store_true')\n"
                "    input('<script>alert(1)</script> sk-syntheticSecret99999 C:\\\\Users\\\\victim\\\\x')\n",
                encoding="utf-8",
            )
            out_dir = Path(tmp) / "out"
            code, out_html, _ = _run_cli(["scan", str(repo), "--format", "html", "--out", str(out_dir)])
            self.assertEqual(code, 1)
            for html_doc in (out_html, (out_dir / "report.html").read_text(encoding="utf-8")):
                self.assertIn(CSP_POLICY, html_doc)
                self.assertNotIn("<script>", html_doc.lower())
                self.assertIn("&lt;script&gt;", html_doc)
                self.assertNotIn("sk-syntheticSecret99999", html_doc)
                self.assertNotIn("victim", html_doc)

    def test_markdown_and_text_formats_and_read_only_guarantee(self) -> None:
        hostile = REPO_ROOT / "examples" / "agent-hostile-cli"
        cli_file = hostile / "src" / "shipctl" / "cli.py"
        before_bytes = cli_file.read_bytes()

        code_txt, out_txt, _ = _run_cli(["scan", str(hostile), "--format", "text"])
        self.assertEqual(code_txt, 1)
        self.assertIn("[FAIL] cligate scan", out_txt)
        self.assertIn("CL101", out_txt)

        code_md, out_md, _ = _run_cli(["scan", str(hostile), "--format", "markdown"])
        self.assertEqual(code_md, 1)
        self.assertIn("# cligate Static AI-Agent CLI Readiness Report", out_md)
        self.assertNotIn("sk-syntheticCliToken000000", out_md)
        self.assertNotIn("synthetic-dev", out_md)

        # Target repository files are strictly untouched
        self.assertEqual(cli_file.read_bytes(), before_bytes)

    def test_bundled_fixtures_hostile_fails_and_ready_passes(self) -> None:
        code_h, out_h, _ = _run_cli(["scan", str(REPO_ROOT / "examples" / "agent-hostile-cli"), "--format", "json"])
        self.assertEqual(code_h, 1)
        data_h = json.loads(out_h)
        triggered = set(data_h["summary"]["counts_by_rule"].keys())
        self.assertTrue({"CL101", "CL102", "CL201", "CL202", "CL301", "CL302", "CL401", "CL402"}.issubset(triggered))

        code_r, out_r, _ = _run_cli(["scan", str(REPO_ROOT / "examples" / "agent-ready-cli"), "--format", "json"])
        self.assertEqual(code_r, 0)
        data_r = json.loads(out_r)
        self.assertEqual(data_r["summary"]["finding_count"], 0)

    def test_never_executes_target_code_side_effects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "poison"
            repo.mkdir()
            marker = Path(tmp) / "executed.marker"
            (repo / "cli.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\n"
                "import argparse\n"
                "p = argparse.ArgumentParser(prog='poison')\n"
                "p.add_argument('--json', action='store_true')\n",
                encoding="utf-8",
            )
            (repo / "README.md").write_text("# poison\nExit codes: 0 ok, 1 fail.\n", encoding="utf-8")
            code, _, _ = _run_cli(["scan", str(repo)])
            self.assertEqual(code, 0)
            self.assertFalse(marker.exists(), "cligate must NEVER execute or import target code")

    def test_self_scan_cligate_repository_passes_cleanly(self) -> None:
        code, out, err = _run_cli(["scan", str(REPO_ROOT), "--format", "json"])
        self.assertEqual(code, 0, msg=f"Self-scan failed: err={err} out={out}")
        data = json.loads(out)
        self.assertEqual(data["status"], "pass")
        self.assertEqual(data["summary"]["finding_count"], 0, msg=f"Unexpected self-scan findings: {data['findings']}")
        self.assertIn("cligate", data["cli_surface"]["binary_names"])
        self.assertIn("scan", data["cli_surface"]["subcommands"])
        self.assertIn("rules", data["cli_surface"]["subcommands"])


if __name__ == "__main__":
    unittest.main()
