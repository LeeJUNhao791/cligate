"""Strictly static multi-language CLI surface, prompt, stdout-pollution, help-budget, and doc-invocation parsers."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import shlex
import tomllib
from typing import Any

from cligate.models import (
    CliFlag,
    CliSubcommand,
    DocFile,
    DocInvocation,
    HelpTextSpan,
    PromptCall,
    RepoCliSurface,
    SourceFile,
    StdoutPollutionHit,
)
from cligate.safety import estimate_tokens

# Non-interactive bypass identifiers recognized in guards & CLI flags
NON_INTERACTIVE_IDENT_TOKENS: frozenset[str] = frozenset(
    {
        "yes",
        "assume_yes",
        "non_interactive",
        "noninteractive",
        "no_input",
        "no_prompt",
        "force",
        "batch",
        "batch_mode",
        "auto_approve",
        "unattended",
        "headless",
        "quiet",
    }
)

NON_INTERACTIVE_ENV_NAMES: frozenset[str] = frozenset(
    {
        "CI",
        "NO_PROMPT",
        "NONINTERACTIVE",
        "NON_INTERACTIVE",
        "DEBIAN_FRONTEND",
        "CLIGATE_NON_INTERACTIVE",
    }
)

_ANSI_RAW_RE = re.compile(r"\x1b\[")
_ANSI_ESC_TEXT_RE = re.compile(r"(?:\\x1b\[|\\033\[|\\u001b\[|\\e\[|\x1b\[)")
_CR_ESC_TEXT_RE = re.compile(r"(?:\\r|\r)")

_EXIT_CODE_DOC_RE = re.compile(
    r"(?i)(?:exit\s*codes?|exit\s*status(?:es)?|return\s*codes?|退出码|退出状态)"
)
_EXIT_NUM_RE = re.compile(
    r"(?i)(?:exits?\s*(?:codes?|status(?:es)?)?[:\s-]*`?[012]`?|`?0`?[\s\S]{0,80}`?1`?)"
)

_SHELL_FENCE_LANGS: frozenset[str] = frozenset(
    {"", "sh", "bash", "shell", "zsh", "console", "terminal", "powershell", "ps1", "pwsh", "cmd", "bat"}
)

_GO_MODULE_RE = re.compile(r"(?m)^\s*module\s+\S+/([A-Za-z0-9._-]+)\s*$")
_GO_COBRA_USE_RE = re.compile(r'Use\s*:\s*"([A-Za-z0-9][A-Za-z0-9_-]*)(?:\s[^"]*)?"')
_GO_COBRA_TEXT_RE = re.compile(r'(?:Short|Long)\s*:\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|`([^`]*)`)')
_GO_FLAG_LONG_SHORT_RE = re.compile(
    r'\.(?:StringVarP|BoolVarP|IntVarP|StringP|BoolP|IntP|Float64P|StringSliceP)\s*\([^)]*?"([A-Za-z0-9][A-Za-z0-9_-]*)"\s*,\s*"([A-Za-z0-9]?)"'
)
_GO_FLAG_LONG_RE = re.compile(
    r'\.(?:StringVar|BoolVar|IntVar|String|Bool|Int|Float64|StringSlice)\s*\([^)]*?"([A-Za-z0-9][A-Za-z0-9_-]*)"'
)

_JS_COMMANDER_OPT_RE = re.compile(
    r"""\.(?:option|requiredOption)\s*\(\s*['"`]([^'"`]+)['"`](?:\s*,\s*['"`]([^'"`]*)['"`])?"""
)
_JS_COMMANDER_CMD_RE = re.compile(
    r"""\.command\s*\(\s*['"`]([A-Za-z0-9][A-Za-z0-9_-]*)(?:\s[^'"`]*)?['"`](?:\s*,\s*['"`]([^'"`]*)['"`])?"""
)
_JS_YARGS_OPT_RE = re.compile(r"""\.option\s*\(\s*['"`]([A-Za-z0-9][A-Za-z0-9_-]*)['"`]\s*,\s*\{""")
_JS_DESC_RE = re.compile(r"""\.(?:description|usage|epilog|epilogue)\s*\(\s*['"`]([^'"`]+)['"`]""")
_JS_NAME_RE = re.compile(r"""\.name\s*\(\s*['"`]([A-Za-z0-9][A-Za-z0-9_.-]*)['"`]\s*\)""")

_RS_CLAP_ARG_ATTR_RE = re.compile(r"#\[(?:arg|clap)\(([^)]*)\)\]")
_RS_CLAP_BUILDER_LONG_RE = re.compile(r'\.long\s*\(\s*"([A-Za-z0-9][A-Za-z0-9_-]*)"\s*\)')
_RS_CLAP_BUILDER_SHORT_RE = re.compile(r"\.short\s*\(\s*'([A-Za-z0-9])'\s*\)")
_RS_CLAP_CMD_NEW_RE = re.compile(r'Command::new\s*\(\s*"([A-Za-z0-9][A-Za-z0-9_-]*)"\s*\)')
_RS_CLAP_ABOUT_RE = re.compile(r'(?:about|long_about)\s*=\s*"([^"\\]*(?:\\.[^"\\]*)*)"')
_RS_FIELD_RE = re.compile(r"^\s*(?:pub\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:")
_RS_VARIANT_RE = re.compile(r"^\s*([A-Z][A-Za-z0-9_]*)\s*(?:\{|\(|,)")


def _snippet_at(lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()[:180]
    return ""


def _camel_to_kebab(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s1).lower()


def _extract_manifest_binaries(manifests: dict[str, tuple[str, str, int]]) -> list[str]:
    names: list[str] = []

    def _add(raw: str) -> None:
        cleaned = raw.strip()
        if cleaned.startswith("@") and "/" in cleaned:
            cleaned = cleaned.split("/", 1)[1]
        if cleaned and cleaned not in names:
            names.append(cleaned)

    if "pyproject.toml" in manifests:
        text, _, _ = manifests["pyproject.toml"]
        try:
            data = tomllib.loads(text)
        except Exception:
            data = {}
        project = data.get("project", {}) if isinstance(data, dict) else {}
        scripts = project.get("scripts", {}) if isinstance(project, dict) else {}
        if isinstance(scripts, dict):
            for script_name in sorted(scripts.keys()):
                if isinstance(script_name, str):
                    _add(script_name)
        poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data, dict) else {}
        if isinstance(poetry, dict) and isinstance(poetry.get("scripts"), dict):
            for script_name in sorted(poetry["scripts"].keys()):
                if isinstance(script_name, str):
                    _add(script_name)
        if not names and isinstance(project, dict) and isinstance(project.get("name"), str):
            _add(project["name"])

    if "package.json" in manifests:
        text, _, _ = manifests["package.json"]
        try:
            data = json.loads(text)
        except Exception:
            data = {}
        if isinstance(data, dict):
            bin_val = data.get("bin")
            if isinstance(bin_val, dict):
                for bin_name in sorted(bin_val.keys()):
                    if isinstance(bin_name, str):
                        _add(bin_name)
            elif isinstance(bin_val, str) and isinstance(data.get("name"), str):
                _add(data["name"])
            elif not names and isinstance(data.get("name"), str):
                _add(data["name"])

    if "Cargo.toml" in manifests:
        text, _, _ = manifests["Cargo.toml"]
        try:
            data = tomllib.loads(text)
        except Exception:
            data = {}
        if isinstance(data, dict):
            bins = data.get("bin")
            if isinstance(bins, list):
                for item in bins:
                    if isinstance(item, dict) and isinstance(item.get("name"), str):
                        _add(item["name"])
            pkg = data.get("package")
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                _add(pkg["name"])

    if "go.mod" in manifests:
        text, _, _ = manifests["go.mod"]
        m = _GO_MODULE_RE.search(text)
        if m:
            _add(m.group(1))

    return names


# ---------------------------------------------------------------------------
# Python AST Extractor (strictly static, never executes or imports target code)
# ---------------------------------------------------------------------------


def _const_str(node: ast.AST | None, string_consts: dict[str, str] | None = None) -> str | None:
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and string_consts is not None:
        return string_consts.get(node.id)
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            else:
                parts.append("{expr}")
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _const_str(node.left, string_consts)
        right = _const_str(node.right, string_consts)
        if left is not None and right is not None:
            return (left + right)[:200_000]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        left_s = _const_str(node.left, string_consts)
        right_s = _const_str(node.right, string_consts)
        if left_s is not None and isinstance(node.right, ast.Constant) and isinstance(node.right.value, int):
            rep = max(0, min(node.right.value, 200))
            return (left_s * rep)[:200_000]
        if right_s is not None and isinstance(node.left, ast.Constant) and isinstance(node.left.value, int):
            rep = max(0, min(node.left.value, 200))
            return (right_s * rep)[:200_000]
    return None


def _get_kw(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    return ""


def _expr_guard_signals(node: ast.AST) -> tuple[bool, bool, bool]:
    """Inspect a Python condition AST node for (has_bypass, has_tty, has_env) guards."""
    has_bypass = False
    has_tty = False
    has_env = False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            fn = _dotted_name(sub.func)
            if fn.endswith(".isatty") or fn == "isatty":
                has_tty = True
            if any(fn.endswith(sfx) for sfx in (".get", "getenv", "os.getenv")):
                for arg in sub.args:
                    s = _const_str(arg)
                    if s and s.upper() in NON_INTERACTIVE_ENV_NAMES:
                        has_env = True
        elif isinstance(sub, ast.Name):
            if sub.id.lower() in NON_INTERACTIVE_IDENT_TOKENS:
                has_bypass = True
        elif isinstance(sub, ast.Attribute):
            if sub.attr.lower() in NON_INTERACTIVE_IDENT_TOKENS:
                has_bypass = True
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if sub.value.upper() in NON_INTERACTIVE_ENV_NAMES:
                has_env = True
    return has_bypass, has_tty, has_env


def _stmt_is_early_exit(body: list[ast.stmt]) -> bool:
    for stmt in body:
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            fn = _dotted_name(stmt.value.func)
            if fn in {"sys.exit", "exit", "raise_exit"} or fn.endswith(".exit"):
                return True
    return False


def _call_routes_to_stderr(call: ast.Call) -> bool:
    file_kw = _get_kw(call, "file")
    if file_kw is not None:
        if "stderr" in _dotted_name(file_kw).lower():
            return True
    err_kw = _get_kw(call, "err")
    if isinstance(err_kw, ast.Constant) and err_kw.value is True:
        return True
    stderr_kw = _get_kw(call, "stderr")
    if isinstance(stderr_kw, ast.Constant) and stderr_kw.value is True:
        return True
    console_kw = _get_kw(call, "console")
    if console_kw is not None:
        src = ast.dump(console_kw)
        if "stderr" in src.lower():
            return True
    return False


def _call_has_tty_disable(call: ast.Call) -> bool:
    disable_kw = _get_kw(call, "disable")
    if disable_kw is None:
        return False
    _, has_tty, has_env = _expr_guard_signals(disable_kw)
    if has_tty or has_env:
        return True
    if isinstance(disable_kw, ast.Constant) and disable_kw.value is True:
        return True
    return False


def _call_args_contain_ansi_or_cr(call: ast.Call) -> tuple[bool, bool]:
    has_ansi = False
    has_cr = False
    for arg in call.args:
        s = _const_str(arg)
        if s is None:
            continue
        if _ANSI_RAW_RE.search(s):
            has_ansi = True
        if "\r" in s:
            has_cr = True
    end_kw = _get_kw(call, "end")
    end_s = _const_str(end_kw)
    if end_s is not None and "\r" in end_s:
        has_cr = True
    return has_ansi, has_cr


class _PythonCliVisitor(ast.NodeVisitor):
    """Static AST analyzer for Python CLI tools."""

    def __init__(self, sf: SourceFile) -> None:
        self.sf = sf
        self.lines = sf.text.splitlines()
        self.frameworks: set[str] = set()
        self.prog_names: list[str] = []
        self.flags: list[CliFlag] = []
        self.subcommands: list[CliSubcommand] = []
        self.prompt_calls: list[PromptCall] = []
        self.stdout_pollution: list[StdoutPollutionHit] = []
        self.help_spans: list[HelpTextSpan] = []
        self.has_non_interactive_env: bool = False

        self._imported_names: dict[str, str] = {}
        self._stderr_console_vars: set[str] = set()
        self._string_consts: dict[str, str] = {}
        self._guard_stack: list[tuple[bool, bool, bool]] = []
        self._block_prior_guards: list[tuple[bool, bool, bool]] = []

    def _current_guards(self) -> tuple[bool, bool, bool]:
        b = any(g[0] for g in self._guard_stack) or any(g[0] for g in self._block_prior_guards)
        t = any(g[1] for g in self._guard_stack) or any(g[1] for g in self._block_prior_guards)
        e = any(g[2] for g in self._guard_stack) or any(g[2] for g in self._block_prior_guards)
        return b, t, e

    def _add_help(self, line: int, kind: str, text: str | None) -> None:
        if not text:
            return
        cleaned = text.strip()
        if not cleaned:
            return
        self.help_spans.append(
            HelpTextSpan(
                file_path=self.sf.rel_path,
                line=line,
                kind=kind,
                text=cleaned,
                estimated_tokens=estimate_tokens(cleaned),
            )
        )

    def _register_flag_token(self, token: str, framework: str, line: int, takes_value: bool = True) -> None:
        # Handle click boolean pair syntax "--flag/--no-flag"
        parts = [p.strip() for p in token.split("/") if p.strip().startswith("-")]
        for part in parts:
            # Strip trailing placeholders like "--out <dir>" or "--env=VAL"
            flag_only = re.split(r"[\s=]", part, maxsplit=1)[0]
            if flag_only.startswith("-") and len(flag_only) >= 2:
                self.flags.append(
                    CliFlag(
                        name=flag_only,
                        framework=framework,
                        file_path=self.sf.rel_path,
                        line=line,
                        takes_value=takes_value,
                    )
                )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            as_name = alias.asname or alias.name
            self._imported_names[as_name] = alias.name
            top = alias.name.split(".")[0]
            if top in {"argparse", "click", "typer"}:
                self.frameworks.add(top)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        top = mod.split(".")[0]
        if top in {"argparse", "click", "typer"}:
            self.frameworks.add(top)
        for alias in node.names:
            as_name = alias.asname or alias.name
            self._imported_names[as_name] = f"{mod}.{alias.name}" if mod else alias.name

    def _resolve_call_name(self, func: ast.AST) -> str:
        raw = _dotted_name(func)
        if not raw:
            return ""
        parts = raw.split(".")
        first = parts[0]
        if first in self._imported_names:
            return ".".join([self._imported_names[first], *parts[1:]])
        return raw

    def _visit_stmt_block(self, stmts: list[ast.stmt]) -> None:
        prior_snapshot = list(self._block_prior_guards)
        try:
            for stmt in stmts:
                self.visit(stmt)
                if isinstance(stmt, ast.If) and _stmt_is_early_exit(stmt.body):
                    sigs = _expr_guard_signals(stmt.test)
                    if any(sigs):
                        self._block_prior_guards.append(sigs)
        finally:
            self._block_prior_guards = prior_snapshot

    def visit_Module(self, node: ast.Module) -> None:
        self._visit_stmt_block(node.body)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._handle_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._handle_function(node)

    def _handle_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        is_click_or_typer_cmd = False
        cmd_framework = ""
        for dec in node.decorator_list:
            dec_call = dec if isinstance(dec, ast.Call) else None
            dec_name = self._resolve_call_name(dec_call.func if dec_call else dec)
            low = dec_name.lower()

            if low.endswith(".option") or low == "click.option":
                self.frameworks.add("click")
                if dec_call is not None:
                    is_flag_kw = _get_kw(dec_call, "is_flag")
                    takes_val = not (isinstance(is_flag_kw, ast.Constant) and is_flag_kw.value is True)
                    for arg in dec_call.args:
                        s = _const_str(arg)
                        if s and s.startswith("-"):
                            self._register_flag_token(s, "click", dec_call.lineno, takes_value=takes_val)
                    self._add_help(dec_call.lineno, "option_help", _const_str(_get_kw(dec_call, "help")))

            elif low.endswith(".command") or low.endswith(".group"):
                fw = "typer" if ("typer" in self.frameworks and not low.startswith("click.")) else "click"
                self.frameworks.add(fw)
                is_click_or_typer_cmd = True
                cmd_framework = fw
                explicit_name: str | None = None
                if dec_call is not None:
                    if dec_call.args:
                        explicit_name = _const_str(dec_call.args[0])
                    if explicit_name is None:
                        explicit_name = _const_str(_get_kw(dec_call, "name"))
                    self._add_help(dec_call.lineno, "command_help", _const_str(_get_kw(dec_call, "help")))
                    self._add_help(dec_call.lineno, "command_help", _const_str(_get_kw(dec_call, "short_help")))
                    self._add_help(dec_call.lineno, "epilog", _const_str(_get_kw(dec_call, "epilog")))
                # Register subcommand if decorated via a group/app variable (not standalone `@click.command`)
                is_group_sub = not low.startswith("click.command") and not low.startswith("click.group")
                if is_group_sub or explicit_name:
                    sub_name = explicit_name or node.name.replace("_", "-")
                    if sub_name not in {"main", "cli", "app"}:
                        self.subcommands.append(
                            CliSubcommand(
                                name=sub_name,
                                framework=fw,
                                file_path=self.sf.rel_path,
                                line=node.lineno,
                            )
                        )

        if is_click_or_typer_cmd:
            doc = ast.get_docstring(node)
            if doc:
                self._add_help(node.lineno, "docstring", doc)

        # Inspect Typer Option(...) defaults and Annotated[..., typer.Option(...)] parameters
        all_args = list(node.args.args) + list(node.args.kwonlyargs)
        defaults_map: dict[str, ast.AST] = {}
        pos_defaults = list(node.args.defaults)
        if pos_defaults:
            for a, d in zip(node.args.args[-len(pos_defaults) :], pos_defaults):
                defaults_map[a.arg] = d
        for a, d in zip(node.args.kwonlyargs, node.args.kw_defaults):
            if d is not None:
                defaults_map[a.arg] = d

        for arg_node in all_args:
            option_calls: list[ast.Call] = []
            default_expr = defaults_map.get(arg_node.arg)
            if isinstance(default_expr, ast.Call) and self._resolve_call_name(default_expr.func).endswith("Option"):
                option_calls.append(default_expr)
            if arg_node.annotation is not None:
                for sub in ast.walk(arg_node.annotation):
                    if isinstance(sub, ast.Call) and self._resolve_call_name(sub.func).endswith("Option"):
                        option_calls.append(sub)
            for opt_call in option_calls:
                self.frameworks.add("typer")
                found_explicit = False
                for pos in opt_call.args:
                    s = _const_str(pos)
                    if s and s.startswith("-"):
                        self._register_flag_token(s, "typer", opt_call.lineno)
                        found_explicit = True
                if not found_explicit:
                    self._register_flag_token(f"--{arg_node.arg.replace('_', '-')}", "typer", opt_call.lineno)
                self._add_help(opt_call.lineno, "option_help", _const_str(_get_kw(opt_call, "help")))
            if is_click_or_typer_cmd and cmd_framework == "typer" and not option_calls:
                # Typer registers keyword-like typed parameters with default values as --param-name
                if arg_node.arg in defaults_map and arg_node.arg not in {"self", "ctx"}:
                    self._register_flag_token(f"--{arg_node.arg.replace('_', '-')}", "typer", node.lineno)

        # Visit function body with fresh block-prior guard scope
        saved_prior = self._block_prior_guards
        self._block_prior_guards = []
        try:
            self._visit_stmt_block(node.body)
        finally:
            self._block_prior_guards = saved_prior

    def visit_Assign(self, node: ast.Assign) -> None:
        # Track `err_console = Console(stderr=True)` so `err_console.status(...)` is recognized as stderr-safe.
        if isinstance(node.value, ast.Call):
            fn = self._resolve_call_name(node.value.func)
            if fn.endswith("Console") and _call_routes_to_stderr(node.value):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        self._stderr_console_vars.add(tgt.id)
        else:
            val_str = _const_str(node.value, self._string_consts)
            if val_str is not None:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        self._string_consts[tgt.id] = val_str
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        sigs = _expr_guard_signals(node.test)
        if sigs[2]:
            self.has_non_interactive_env = True
        self._guard_stack.append(sigs)
        try:
            self._visit_stmt_block(node.body)
        finally:
            self._guard_stack.pop()
        if node.orelse:
            self._guard_stack.append(sigs)
            try:
                self._visit_stmt_block(node.orelse)
            finally:
                self._guard_stack.pop()

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self.visit(node.test)
        sigs = _expr_guard_signals(node.test)
        if sigs[2]:
            self.has_non_interactive_env = True
        self._guard_stack.append(sigs)
        try:
            self.visit(node.body)
            self.visit(node.orelse)
        finally:
            self._guard_stack.pop()

    def visit_Call(self, node: ast.Call) -> None:
        resolved = self._resolve_call_name(node.func)
        raw = _dotted_name(node.func)
        low_res = resolved.lower()

        # Track non-interactive environment variable checks anywhere in CLI source
        if any(raw.endswith(sfx) for sfx in ("os.getenv", "environ.get")) or resolved in {"os.getenv", "os.environ.get"}:
            for arg in node.args:
                s = _const_str(arg)
                if s and s.upper() in NON_INTERACTIVE_ENV_NAMES:
                    self.has_non_interactive_env = True

        # 1. argparse ArgumentParser / add_argument / add_parser
        if resolved.endswith("ArgumentParser") or raw.endswith("ArgumentParser"):
            self.frameworks.add("argparse")
            prog = _const_str(_get_kw(node, "prog"), self._string_consts)
            if prog:
                self.prog_names.append(prog)
            self._add_help(node.lineno, "description", _const_str(_get_kw(node, "description"), self._string_consts))
            self._add_help(node.lineno, "epilog", _const_str(_get_kw(node, "epilog"), self._string_consts))

        elif raw.endswith(".add_argument"):
            self.frameworks.add("argparse")
            action_kw = _get_kw(node, "action")
            action_str = _const_str(action_kw, self._string_consts) or _dotted_name(action_kw) if action_kw is not None else ""
            takes_val = action_str not in {"store_true", "store_false", "count", "version", "help"}
            is_bool_opt = "BooleanOptionalAction" in action_str
            for arg in node.args:
                s = _const_str(arg, self._string_consts)
                if s and s.startswith("-"):
                    self._register_flag_token(s, "argparse", node.lineno, takes_value=takes_val)
                    if is_bool_opt and s.startswith("--") and not s.startswith("--no-"):
                        self._register_flag_token(f"--no-{s[2:]}", "argparse", node.lineno, takes_value=False)
            self._add_help(node.lineno, "option_help", _const_str(_get_kw(node, "help"), self._string_consts))

        elif raw.endswith(".add_parser"):
            self.frameworks.add("argparse")
            if node.args:
                sub_name = _const_str(node.args[0], self._string_consts)
                if sub_name:
                    self.subcommands.append(
                        CliSubcommand(
                            name=sub_name,
                            framework="argparse",
                            file_path=self.sf.rel_path,
                            line=node.lineno,
                        )
                    )
            aliases_kw = _get_kw(node, "aliases")
            if isinstance(aliases_kw, (ast.List, ast.Tuple)):
                for elt in aliases_kw.elts:
                    alias_s = _const_str(elt, self._string_consts)
                    if alias_s:
                        self.subcommands.append(
                            CliSubcommand(
                                name=alias_s,
                                framework="argparse",
                                file_path=self.sf.rel_path,
                                line=node.lineno,
                            )
                        )
            self._add_help(node.lineno, "command_help", _const_str(_get_kw(node, "help"), self._string_consts))
            self._add_help(node.lineno, "description", _const_str(_get_kw(node, "description"), self._string_consts))
            self._add_help(node.lineno, "epilog", _const_str(_get_kw(node, "epilog"), self._string_consts))

        elif resolved.endswith("typer.Typer") or raw.endswith("Typer"):
            self.frameworks.add("typer")
            self._add_help(node.lineno, "description", _const_str(_get_kw(node, "help"), self._string_consts))

        # 2. Interactive TTY prompt detection (CL101 / CL102)
        prompt_label: str | None = None
        if raw == "input" or resolved == "builtins.input":
            prompt_label = "input()"
        elif resolved in {"getpass.getpass", "getpass"} or raw in {"getpass.getpass"}:
            prompt_label = "getpass.getpass()"
        elif resolved in {"click.prompt", "click.confirm", "click.pause"}:
            prompt_label = f"{resolved}()"
        elif resolved in {"typer.prompt", "typer.confirm"}:
            prompt_label = f"{resolved}()"
        elif low_res.endswith(".ask") and any(
            k in resolved for k in ("Prompt", "Confirm", "IntPrompt", "FloatPrompt", "questionary")
        ):
            prompt_label = f"{resolved}()"
        elif resolved.startswith("questionary.") and resolved.split(".")[-1] in {
            "text",
            "confirm",
            "select",
            "password",
            "checkbox",
            "path",
            "autocomplete",
        }:
            prompt_label = f"{resolved}()"

        if prompt_label is not None:
            has_bypass, has_tty, has_env = self._current_guards()
            self.prompt_calls.append(
                PromptCall(
                    call_name=prompt_label,
                    language="python",
                    file_path=self.sf.rel_path,
                    line=node.lineno,
                    snippet=_snippet_at(self.lines, node.lineno),
                    has_bypass_guard=has_bypass,
                    has_tty_guard=has_tty,
                    has_env_guard=has_env,
                )
            )

        # 3. Non-TTY stdout pollution detection (CL201)
        _, has_tty_guard, _ = self._current_guards()
        if resolved in {"tqdm.tqdm", "tqdm", "tqdm.trange", "trange"} or raw in {"tqdm", "trange"}:
            if not _call_routes_to_stderr(node) and not _call_has_tty_disable(node) and not has_tty_guard:
                self.stdout_pollution.append(
                    StdoutPollutionHit(
                        kind="tqdm",
                        language="python",
                        file_path=self.sf.rel_path,
                        line=node.lineno,
                        snippet=_snippet_at(self.lines, node.lineno),
                    )
                )
        elif resolved in {
            "rich.progress.Progress",
            "rich.progress.track",
        } or raw in {"Progress", "rich.Progress", "rich.progress.Progress"}:
            if not _call_routes_to_stderr(node) and not has_tty_guard:
                self.stdout_pollution.append(
                    StdoutPollutionHit(
                        kind="rich_progress",
                        language="python",
                        file_path=self.sf.rel_path,
                        line=node.lineno,
                        snippet=_snippet_at(self.lines, node.lineno),
                    )
                )
        elif raw.endswith(".status") and isinstance(node.func, ast.Attribute):
            owner = _dotted_name(node.func.value)
            if owner not in self._stderr_console_vars and not _call_routes_to_stderr(node) and not has_tty_guard:
                if "console" in owner.lower() or "rich" in resolved.lower():
                    self.stdout_pollution.append(
                        StdoutPollutionHit(
                            kind="rich_progress",
                            language="python",
                            file_path=self.sf.rel_path,
                            line=node.lineno,
                            snippet=_snippet_at(self.lines, node.lineno),
                        )
                    )
        elif raw in {"print", "sys.stdout.write", "stdout.write", "click.echo"} or resolved in {
            "builtins.print",
            "sys.stdout.write",
            "click.echo",
        }:
            if not _call_routes_to_stderr(node) and not has_tty_guard:
                has_ansi, has_cr = _call_args_contain_ansi_or_cr(node)
                if has_ansi:
                    self.stdout_pollution.append(
                        StdoutPollutionHit(
                            kind="ansi_stdout",
                            language="python",
                            file_path=self.sf.rel_path,
                            line=node.lineno,
                            snippet=_snippet_at(self.lines, node.lineno),
                        )
                    )
                elif has_cr:
                    self.stdout_pollution.append(
                        StdoutPollutionHit(
                            kind="cr_stdout",
                            language="python",
                            file_path=self.sf.rel_path,
                            line=node.lineno,
                            snippet=_snippet_at(self.lines, node.lineno),
                        )
                    )

        self.generic_visit(node)


def _extract_python_file(
    sf: SourceFile,
    *,
    frameworks: set[str],
    prog_names: list[str],
    flags: list[CliFlag],
    subcommands: list[CliSubcommand],
    prompt_calls: list[PromptCall],
    stdout_pollution: list[StdoutPollutionHit],
    help_spans: list[HelpTextSpan],
) -> bool:
    try:
        tree = ast.parse(sf.text, filename=sf.rel_path)
    except SyntaxError:
        return False

    visitor = _PythonCliVisitor(sf)
    visitor.visit(tree)
    frameworks.update(visitor.frameworks)
    prog_names.extend(visitor.prog_names)
    flags.extend(visitor.flags)
    subcommands.extend(visitor.subcommands)
    prompt_calls.extend(visitor.prompt_calls)
    stdout_pollution.extend(visitor.stdout_pollution)
    help_spans.extend(visitor.help_spans)
    return visitor.has_non_interactive_env


# ---------------------------------------------------------------------------
# JS/TS, Go, and Rust Static Extractors (pure regex/line scanning)
# ---------------------------------------------------------------------------


def _nearby_context(lines: list[str], idx: int, window: int = 6) -> str:
    start = max(0, idx - window)
    end = min(len(lines), idx + 2)
    return "\n".join(lines[start:end])


def _extract_js_ts_file(
    sf: SourceFile,
    *,
    frameworks: set[str],
    prog_names: list[str],
    flags: list[CliFlag],
    subcommands: list[CliSubcommand],
    prompt_calls: list[PromptCall],
    stdout_pollution: list[StdoutPollutionHit],
    help_spans: list[HelpTextSpan],
) -> bool:
    text = sf.text
    lines = text.splitlines()
    has_non_interactive_env = bool(re.search(r"process\.env\.(?:CI|NO_PROMPT|NONINTERACTIVE)\b", text))
    uses_clack = "@clack/prompts" in text
    uses_commander = "commander" in text or ".option(" in text
    uses_yargs = "yargs" in text

    if uses_commander and ".option(" in text:
        frameworks.add("commander")
    if uses_yargs:
        frameworks.add("yargs")

    for m in _JS_NAME_RE.finditer(text):
        prog_names.append(m.group(1))

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("*"):
            continue

        # Commander options
        for m in _JS_COMMANDER_OPT_RE.finditer(line):
            spec = m.group(1)
            desc = m.group(2) or ""
            frameworks.add("commander")
            for tok in re.findall(r"--[A-Za-z0-9][A-Za-z0-9_-]*|-[A-Za-z0-9]\b", spec):
                flags.append(CliFlag(name=tok, framework="commander", file_path=sf.rel_path, line=idx))
            if desc.strip():
                help_spans.append(
                    HelpTextSpan(sf.rel_path, idx, "option_help", desc.strip(), estimate_tokens(desc.strip()))
                )

        # Yargs options
        if uses_yargs:
            for m in _JS_YARGS_OPT_RE.finditer(line):
                opt = m.group(1)
                prefix = "-" if len(opt) == 1 else "--"
                flags.append(CliFlag(name=f"{prefix}{opt}", framework="yargs", file_path=sf.rel_path, line=idx))

        # Commander / yargs subcommands
        for m in _JS_COMMANDER_CMD_RE.finditer(line):
            sub_name = m.group(1)
            desc = m.group(2) or ""
            fw = "yargs" if uses_yargs and not uses_commander else "commander"
            subcommands.append(CliSubcommand(name=sub_name, framework=fw, file_path=sf.rel_path, line=idx))
            if desc.strip():
                help_spans.append(
                    HelpTextSpan(sf.rel_path, idx, "command_help", desc.strip(), estimate_tokens(desc.strip()))
                )

        for m in _JS_DESC_RE.finditer(line):
            desc = m.group(1).strip()
            if desc:
                help_spans.append(HelpTextSpan(sf.rel_path, idx, "description", desc, estimate_tokens(desc)))

        # Interactive prompt detection (CL101)
        prompt_match: str | None = None
        if re.search(r"\b(?:readline|rl)\w*\.question\s*\(", line):
            prompt_match = "readline.question()"
        elif re.search(r"\binquirer\.prompt\s*\(", line):
            prompt_match = "inquirer.prompt()"
        elif re.search(r"(?<![A-Za-z0-9_.])prompts\s*\(", line):
            prompt_match = "prompts()"
        elif uses_clack and re.search(r"\b(?:clack\.)?(?:text|confirm|select|password|multiselect)\s*\(", line):
            prompt_match = "@clack/prompts"

        if prompt_match is not None:
            ctx = _nearby_context(lines, idx - 1)
            has_tty = bool(re.search(r"\bisTTY\b|\bisatty\b", ctx))
            has_bypass = bool(re.search(r"\b(?:yes|nonInteractive|noInput|force|batch|assumeYes)\b", ctx, re.I))
            has_env = bool(re.search(r"process\.env\.(?:CI|NO_PROMPT|NONINTERACTIVE)\b", ctx))
            prompt_calls.append(
                PromptCall(
                    call_name=prompt_match,
                    language=sf.language,
                    file_path=sf.rel_path,
                    line=idx,
                    snippet=stripped[:180],
                    has_bypass_guard=has_bypass,
                    has_tty_guard=has_tty,
                    has_env_guard=has_env,
                )
            )

        # Stdout pollution detection (CL201)
        ctx = _nearby_context(lines, idx - 1)
        has_tty = bool(re.search(r"\bisTTY\b|\bisatty\b", ctx))
        if re.search(r"(?<![A-Za-z0-9_.])ora\s*\(", line):
            if "stderr" not in line.lower() and "stderr" not in ctx.lower() and not has_tty:
                stdout_pollution.append(
                    StdoutPollutionHit("ora", sf.language, sf.rel_path, idx, stripped[:180])
                )
        elif re.search(r"\b(?:process\.stdout\.write|console\.log)\s*\(", line):
            if not has_tty:
                if _ANSI_ESC_TEXT_RE.search(line):
                    stdout_pollution.append(
                        StdoutPollutionHit("ansi_stdout", sf.language, sf.rel_path, idx, stripped[:180])
                    )
                elif _CR_ESC_TEXT_RE.search(line):
                    stdout_pollution.append(
                        StdoutPollutionHit("cr_stdout", sf.language, sf.rel_path, idx, stripped[:180])
                    )

    return has_non_interactive_env


def _extract_go_file(
    sf: SourceFile,
    *,
    frameworks: set[str],
    prog_names: list[str],
    flags: list[CliFlag],
    subcommands: list[CliSubcommand],
    prompt_calls: list[PromptCall],
    stdout_pollution: list[StdoutPollutionHit],
    help_spans: list[HelpTextSpan],
) -> bool:
    text = sf.text
    lines = text.splitlines()
    has_non_interactive_env = bool(re.search(r'os\.Getenv\s*\(\s*"(?:CI|NO_PROMPT|NONINTERACTIVE)"\s*\)', text))
    uses_cobra = "cobra" in text
    if uses_cobra:
        frameworks.add("cobra")

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        if uses_cobra:
            m_use = _GO_COBRA_USE_RE.search(line)
            if m_use:
                cmd_tok = m_use.group(1)
                # Distinguish root cmd vs subcommand conservatively
                if re.search(r"\broot(?:Cmd|Command)\b", line, re.I):
                    prog_names.append(cmd_tok)
                else:
                    subcommands.append(CliSubcommand(cmd_tok, "cobra", sf.rel_path, idx))
            m_txt = _GO_COBRA_TEXT_RE.search(line)
            if m_txt:
                val = (m_txt.group(1) or m_txt.group(2) or "").strip()
                if val:
                    help_spans.append(HelpTextSpan(sf.rel_path, idx, "description", val, estimate_tokens(val)))

        for m in _GO_FLAG_LONG_SHORT_RE.finditer(line):
            fw = "cobra" if uses_cobra else "flag"
            frameworks.add(fw)
            flags.append(CliFlag(f"--{m.group(1)}", fw, sf.rel_path, idx))
            if m.group(2):
                flags.append(CliFlag(f"-{m.group(2)}", fw, sf.rel_path, idx))
        if not _GO_FLAG_LONG_SHORT_RE.search(line):
            for m in _GO_FLAG_LONG_RE.finditer(line):
                fw = "cobra" if uses_cobra else "flag"
                frameworks.add(fw)
                flags.append(CliFlag(f"--{m.group(1)}", fw, sf.rel_path, idx))

        # Prompts
        if re.search(r"\b(?:fmt\.Scan\w*|survey\.Ask\w*|promptui\.Prompt|ReadString\s*\()", line):
            ctx = _nearby_context(lines, idx - 1)
            has_tty = bool(re.search(r"\b(?:IsTerminal|isatty|ModeCharDevice)\b", ctx))
            has_bypass = bool(re.search(r"\b(?:yes|nonInteractive|noInput|force|assumeYes)\b", ctx, re.I))
            has_env = bool(re.search(r'"(?:CI|NO_PROMPT|NONINTERACTIVE)"', ctx))
            prompt_calls.append(
                PromptCall("go_prompt", "go", sf.rel_path, idx, stripped[:180], has_bypass, has_tty, has_env)
            )

        # Stdout pollution
        if re.search(r"\b(?:fmt\.Print(?:f|ln)?|os\.Stdout\.Write)\s*\(", line):
            ctx = _nearby_context(lines, idx - 1)
            if not re.search(r"\b(?:IsTerminal|isatty|ModeCharDevice|os\.Stderr)\b", ctx):
                if _ANSI_ESC_TEXT_RE.search(line):
                    stdout_pollution.append(StdoutPollutionHit("ansi_stdout", "go", sf.rel_path, idx, stripped[:180]))
                elif _CR_ESC_TEXT_RE.search(line):
                    stdout_pollution.append(StdoutPollutionHit("cr_stdout", "go", sf.rel_path, idx, stripped[:180]))

    return has_non_interactive_env


def _extract_rust_file(
    sf: SourceFile,
    *,
    frameworks: set[str],
    prog_names: list[str],
    flags: list[CliFlag],
    subcommands: list[CliSubcommand],
    prompt_calls: list[PromptCall],
    stdout_pollution: list[StdoutPollutionHit],
    help_spans: list[HelpTextSpan],
) -> bool:
    text = sf.text
    lines = text.splitlines()
    has_non_interactive_env = bool(re.search(r'env::var\s*\(\s*"(?:CI|NO_PROMPT|NONINTERACTIVE)"\s*\)', text))
    uses_clap = "clap" in text
    if uses_clap:
        frameworks.add("clap")

    in_subcommand_enum = False
    enum_brace_depth = 0
    pending_arg_attr: str | None = None

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue

        if uses_clap:
            if "Subcommand" in line and "derive" in line:
                in_subcommand_enum = True
                enum_brace_depth = 0
            elif in_subcommand_enum:
                enum_brace_depth += line.count("{") - line.count("}")
                if enum_brace_depth == 1:
                    mv = _RS_VARIANT_RE.match(line)
                    if mv:
                        subcommands.append(CliSubcommand(_camel_to_kebab(mv.group(1)), "clap", sf.rel_path, idx))
                if enum_brace_depth <= 0 and "}" in line:
                    in_subcommand_enum = False

            m_attr = _RS_CLAP_ARG_ATTR_RE.search(line)
            if m_attr:
                pending_arg_attr = m_attr.group(1)
                for m_long in re.finditer(r'long\s*=\s*"([A-Za-z0-9][A-Za-z0-9_-]*)"', pending_arg_attr):
                    flags.append(CliFlag(f"--{m_long.group(1)}", "clap", sf.rel_path, idx))
                for m_short in re.finditer(r"short\s*=\s*'([A-Za-z0-9])'", pending_arg_attr):
                    flags.append(CliFlag(f"-{m_short.group(1)}", "clap", sf.rel_path, idx))
                continue

            if pending_arg_attr is not None:
                mf = _RS_FIELD_RE.match(line)
                if mf:
                    fname = mf.group(1).replace("_", "-")
                    if re.search(r"\blong\b(?!\s*=)", pending_arg_attr):
                        flags.append(CliFlag(f"--{fname}", "clap", sf.rel_path, idx))
                    if re.search(r"\bshort\b(?!\s*=)", pending_arg_attr):
                        flags.append(CliFlag(f"-{fname[0]}", "clap", sf.rel_path, idx))
                    pending_arg_attr = None

            for m in _RS_CLAP_BUILDER_LONG_RE.finditer(line):
                flags.append(CliFlag(f"--{m.group(1)}", "clap", sf.rel_path, idx))
            for m in _RS_CLAP_BUILDER_SHORT_RE.finditer(line):
                flags.append(CliFlag(f"-{m.group(1)}", "clap", sf.rel_path, idx))
            for m in _RS_CLAP_CMD_NEW_RE.finditer(line):
                subcommands.append(CliSubcommand(m.group(1), "clap", sf.rel_path, idx))
            for m in _RS_CLAP_ABOUT_RE.finditer(line):
                val = m.group(1).strip()
                if val:
                    help_spans.append(HelpTextSpan(sf.rel_path, idx, "description", val, estimate_tokens(val)))

        if re.search(r"\b(?:dialoguer::|inquire::|stdin\(\)\.read_line\s*\()", line):
            ctx = _nearby_context(lines, idx - 1)
            has_tty = bool(re.search(r"\b(?:is_terminal|isatty)\b", ctx))
            has_bypass = bool(re.search(r"\b(?:yes|non_interactive|no_input|force)\b", ctx, re.I))
            has_env = bool(re.search(r'"(?:CI|NO_PROMPT|NONINTERACTIVE)"', ctx))
            prompt_calls.append(
                PromptCall("rust_prompt", "rust", sf.rel_path, idx, stripped[:180], has_bypass, has_tty, has_env)
            )

        if re.search(r"\b(?:print!|println!|ProgressBar::new)\s*\(", line):
            ctx = _nearby_context(lines, idx - 1)
            if not re.search(r"\b(?:is_terminal|isatty|eprint|stderr)\b", ctx):
                if "ProgressBar::new" in line and "stderr" not in ctx.lower():
                    stdout_pollution.append(StdoutPollutionHit("indicatif", "rust", sf.rel_path, idx, stripped[:180]))
                elif _ANSI_ESC_TEXT_RE.search(line):
                    stdout_pollution.append(
                        StdoutPollutionHit("ansi_stdout", "rust", sf.rel_path, idx, stripped[:180])
                    )
                elif _CR_ESC_TEXT_RE.search(line):
                    stdout_pollution.append(StdoutPollutionHit("cr_stdout", "rust", sf.rel_path, idx, stripped[:180]))

    return has_non_interactive_env


# ---------------------------------------------------------------------------
# Documentation Fenced Code Block Invocation Extractor (CL301 / CL302 / CL402)
# ---------------------------------------------------------------------------


def _split_shell_segments(command_line: str) -> list[str]:
    """Split a shell line on unquoted `&&`, `||`, `;`, or `|` operators."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(command_line)
    while i < n:
        ch = command_line[i]
        if ch == "\\" and not in_single and i + 1 < n:
            buf.append(ch)
            buf.append(command_line[i + 1])
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch in {";", "|"}:
                if command_line[i : i + 2] == "||":
                    i += 2
                else:
                    i += 1
                segments.append("".join(buf).strip())
                buf = []
                continue
            if command_line[i : i + 2] == "&&":
                segments.append("".join(buf).strip())
                buf = []
                i += 2
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return [seg for seg in segments if seg]


def _tokenize_shell(segment: str) -> list[str]:
    try:
        return shlex.split(segment, comments=True)
    except ValueError:
        # Fallback for unclosed quotes in synthetic docs
        return [t for t in segment.split() if not t.startswith("#")]


def _parse_invocation_tokens(
    tokens: list[str],
    binary_set: set[str],
    flag_takes_value: dict[str, bool],
    has_subcommands: bool,
) -> tuple[str, str | None, tuple[str, ...]] | None:
    """Match a shell token stream against known CLI binary names and extract (binary, subcommand, flags)."""
    idx = 0
    # Strip leading shell prompt markers or env assignments (`ENV=val`)
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in {"$", ">", "PS>", "sudo", "env", "npx", "uvx", "poetry", "uv"}:
            if tok in {"poetry", "uv"} and idx + 1 < len(tokens) and tokens[idx + 1] == "run":
                idx += 2
                continue
            if tok in {"$", ">", "PS>", "sudo", "env", "npx", "uvx"}:
                idx += 1
                continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            idx += 1
            continue
        break

    if idx >= len(tokens):
        return None

    matched_bin: str | None = None
    arg_start = idx + 1
    head = tokens[idx]
    head_base = Path(head).name
    if head_base.endswith(".exe"):
        head_base = head_base[:-4]

    # Direct binary invocation: `mycli ...`
    if head_base in binary_set:
        matched_bin = head_base
    # Python module invocation: `python [-B] -m mycli ...`
    elif head_base in {"python", "python3", "py"}:
        j = idx + 1
        while j < len(tokens) and tokens[j].startswith("-") and tokens[j] != "-m":
            j += 1
        if j + 1 < len(tokens) and tokens[j] == "-m":
            mod_name = tokens[j + 1].split(".")[0]
            if mod_name in binary_set:
                matched_bin = mod_name
                arg_start = j + 2

    if matched_bin is None:
        return None

    rest = tokens[arg_start:]
    subcommand: str | None = None
    doc_flags: list[str] = []

    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            break
        if tok in {"|", ">", ">>", "2>&1", "1>&2"} or tok.startswith(">") or tok.startswith("<"):
            break
        if tok.startswith("-"):
            if tok == "-" or re.match(r"^-\d+(?:\.\d+)?$", tok):
                i += 1
                continue
            if "<" in tok or ">" in tok or "..." in tok or "[" in tok or "]" in tok:
                i += 1
                continue
            flag_tok = tok.split("=", 1)[0]
            if flag_tok.startswith("--"):
                doc_flags.append(flag_tok)
                if "=" not in tok and flag_takes_value.get(flag_tok, False) and i + 1 < len(rest):
                    if not rest[i + 1].startswith("-"):
                        i += 2
                        continue
            else:
                # Short flag(s)
                if len(flag_tok) == 2:
                    doc_flags.append(flag_tok)
                    if flag_takes_value.get(flag_tok, False) and i + 1 < len(rest):
                        if not rest[i + 1].startswith("-"):
                            i += 2
                            continue
                elif len(flag_tok) > 2 and flag_tok[1:].isalpha():
                    for ch in flag_tok[1:]:
                        doc_flags.append(f"-{ch}")
            i += 1
            continue

        # Positional token: first positional may be a subcommand if repo defines subcommands
        if has_subcommands and subcommand is None:
            is_placeholder = (
                tok.startswith("<")
                or tok.startswith("[")
                or tok in {".", "..", "..."}
                or "/" in tok
                or "\\" in tok
                or "." in tok
            )
            if not is_placeholder and re.match(r"^[A-Za-z][A-Za-z0-9_-]*$", tok):
                subcommand = tok
        i += 1

    return matched_bin, subcommand, tuple(doc_flags)


def _extract_doc_invocations(
    doc_files: list[DocFile],
    binary_names: tuple[str, ...],
    flags: list[CliFlag],
    subcommands: list[CliSubcommand],
) -> tuple[list[DocInvocation], bool]:
    """Extract CLI invocations from fenced code blocks and check exit-code documentation."""
    invocations: list[DocInvocation] = []
    binary_set = set(binary_names)
    flag_takes_value: dict[str, bool] = {}
    for fl in flags:
        flag_takes_value[fl.name] = fl.takes_value
    has_subcommands = len(subcommands) > 0
    has_exit_code_docs = False

    for doc in doc_files:
        if _EXIT_CODE_DOC_RE.search(doc.text) and _EXIT_NUM_RE.search(doc.text):
            has_exit_code_docs = True

        lines = doc.text.splitlines()
        in_fence = False
        fence_marker = ""
        fence_lang = ""
        logical_buf = ""
        logical_start_line = 0

        def _flush_logical(cmd_text: str, line_no: int) -> None:
            if not cmd_text.strip() or not binary_set:
                return
            for seg in _split_shell_segments(cmd_text):
                stripped = seg.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if stripped.startswith("$ "):
                    stripped = stripped[2:].strip()
                elif stripped.startswith("PS> "):
                    stripped = stripped[4:].strip()
                tokens = _tokenize_shell(stripped)
                if not tokens:
                    continue
                parsed = _parse_invocation_tokens(tokens, binary_set, flag_takes_value, has_subcommands)
                if parsed is not None:
                    bname, sub, dflags = parsed
                    invocations.append(
                        DocInvocation(
                            doc_path=doc.rel_path,
                            line=line_no,
                            binary=bname,
                            raw_command=stripped[:200],
                            subcommand=sub,
                            flags=dflags,
                        )
                    )

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            m_fence = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
            if m_fence:
                marker = m_fence.group(1)
                info = m_fence.group(2).strip().split()[0].lower() if m_fence.group(2).strip() else ""
                if not in_fence:
                    in_fence = True
                    fence_marker = marker[0]
                    fence_lang = info
                    logical_buf = ""
                elif marker[0] == fence_marker and not m_fence.group(2).strip():
                    if logical_buf:
                        _flush_logical(logical_buf, logical_start_line)
                        logical_buf = ""
                    in_fence = False
                continue

            if not in_fence or fence_lang not in _SHELL_FENCE_LANGS:
                continue

            if not logical_buf:
                if not stripped or stripped.startswith("#"):
                    continue
                logical_start_line = idx

            if stripped.endswith("\\"):
                logical_buf += " " + stripped[:-1].strip()
            else:
                logical_buf += " " + stripped
                _flush_logical(logical_buf.strip(), logical_start_line)
                logical_buf = ""

        if logical_buf:
            _flush_logical(logical_buf.strip(), logical_start_line)

    return invocations, has_exit_code_docs


def analyze_repo_surface(
    target_path: Path,
    manifests: dict[str, tuple[str, str, int]],
    source_files: list[SourceFile],
    doc_files: list[DocFile],
) -> RepoCliSurface:
    """Parse all bounded source, manifest, and doc files statically into a RepoCliSurface."""
    frameworks: set[str] = set()
    prog_names: list[str] = []
    flags: list[CliFlag] = []
    subcommands: list[CliSubcommand] = []
    prompt_calls: list[PromptCall] = []
    stdout_pollution: list[StdoutPollutionHit] = []
    help_spans: list[HelpTextSpan] = []
    has_non_interactive_env = False

    manifest_bins = _extract_manifest_binaries(manifests)

    for sf in source_files:
        if sf.language == "python":
            env_flag = _extract_python_file(
                sf,
                frameworks=frameworks,
                prog_names=prog_names,
                flags=flags,
                subcommands=subcommands,
                prompt_calls=prompt_calls,
                stdout_pollution=stdout_pollution,
                help_spans=help_spans,
            )
        elif sf.language in {"javascript", "typescript"}:
            env_flag = _extract_js_ts_file(
                sf,
                frameworks=frameworks,
                prog_names=prog_names,
                flags=flags,
                subcommands=subcommands,
                prompt_calls=prompt_calls,
                stdout_pollution=stdout_pollution,
                help_spans=help_spans,
            )
        elif sf.language == "go":
            env_flag = _extract_go_file(
                sf,
                frameworks=frameworks,
                prog_names=prog_names,
                flags=flags,
                subcommands=subcommands,
                prompt_calls=prompt_calls,
                stdout_pollution=stdout_pollution,
                help_spans=help_spans,
            )
        elif sf.language == "rust":
            env_flag = _extract_rust_file(
                sf,
                frameworks=frameworks,
                prog_names=prog_names,
                flags=flags,
                subcommands=subcommands,
                prompt_calls=prompt_calls,
                stdout_pollution=stdout_pollution,
                help_spans=help_spans,
            )
        else:
            env_flag = False
        has_non_interactive_env = has_non_interactive_env or env_flag

    all_bins: list[str] = []
    for name in [*manifest_bins, *prog_names]:
        cleaned = name.strip()
        if cleaned and cleaned not in all_bins:
            all_bins.append(cleaned)
    if not all_bins:
        fallback = target_path.stem if target_path.is_file() else target_path.name
        if fallback and fallback not in {".", ""}:
            all_bins.append(fallback)

    binary_names = tuple(all_bins)
    doc_invocations, has_exit_code_docs = _extract_doc_invocations(doc_files, binary_names, flags, subcommands)

    # Also treat explicit exit-code mentions in CLI help descriptions as documented exit codes
    if not has_exit_code_docs:
        combined_help = "\n".join(span.text for span in help_spans)
        if _EXIT_CODE_DOC_RE.search(combined_help) and _EXIT_NUM_RE.search(combined_help):
            has_exit_code_docs = True

    return RepoCliSurface(
        binary_names=binary_names,
        frameworks=tuple(sorted(frameworks)),
        flags=tuple(flags),
        subcommands=tuple(subcommands),
        prompt_calls=tuple(prompt_calls),
        stdout_pollution=tuple(stdout_pollution),
        help_spans=tuple(help_spans),
        doc_invocations=tuple(doc_invocations),
        has_non_interactive_env=has_non_interactive_env,
        has_exit_code_docs=has_exit_code_docs,
        source_files=tuple(source_files),
        doc_files=tuple(doc_files),
    )
