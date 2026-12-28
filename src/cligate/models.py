"""Shared data models for cligate static AI-agent CLI readiness analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class RuleSpec:
    """Catalog metadata for a deterministic CL1xx-CL4xx rule."""

    rule_id: str
    rule_name: str
    family: str
    default_severity: str
    summary: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SourceFile:
    """Bounded read-only source file loaded from target repository."""

    rel_path: str
    language: str  # python | javascript | typescript | go | rust
    sha256: str
    size_bytes: int
    text: str


@dataclass(frozen=True)
class DocFile:
    """Bounded read-only documentation or agent instruction file."""

    rel_path: str
    doc_kind: str  # readme | agents | claude | skill | docs
    sha256: str
    size_bytes: int
    text: str


@dataclass(frozen=True)
class CliFlag:
    """CLI flag statically extracted from source AST/parser definitions."""

    name: str  # e.g., "--json" or "-y"
    framework: str
    file_path: str
    line: int
    takes_value: bool = True


@dataclass(frozen=True)
class CliSubcommand:
    """CLI subcommand statically extracted from source AST/parser definitions."""

    name: str
    framework: str
    file_path: str
    line: int


@dataclass(frozen=True)
class PromptCall:
    """Interactive prompt invocation detected statically in CLI source."""

    call_name: str
    language: str
    file_path: str
    line: int
    snippet: str
    has_bypass_guard: bool
    has_tty_guard: bool
    has_env_guard: bool


@dataclass(frozen=True)
class StdoutPollutionHit:
    """Progress bar, spinner, or raw ANSI/CR write to stdout without stderr/isatty guard."""

    kind: str  # tqdm | rich_progress | ora | ansi_stdout | cr_stdout | indicatif
    language: str
    file_path: str
    line: int
    snippet: str


@dataclass(frozen=True)
class HelpTextSpan:
    """Static CLI --help description, epilog, or option help text contributing to token budget."""

    file_path: str
    line: int
    kind: str  # description | epilog | option_help | command_help | docstring
    text: str
    estimated_tokens: int


@dataclass(frozen=True)
class DocInvocation:
    """CLI command invocation extracted from a fenced code block in Markdown docs/agent files."""

    doc_path: str
    line: int
    binary: str
    raw_command: str
    subcommand: str | None
    flags: tuple[str, ...]


@dataclass(frozen=True)
class RepoCliSurface:
    """Aggregated static CLI surface of a target repository."""

    binary_names: tuple[str, ...]
    frameworks: tuple[str, ...]
    flags: tuple[CliFlag, ...]
    subcommands: tuple[CliSubcommand, ...]
    prompt_calls: tuple[PromptCall, ...]
    stdout_pollution: tuple[StdoutPollutionHit, ...]
    help_spans: tuple[HelpTextSpan, ...]
    doc_invocations: tuple[DocInvocation, ...]
    has_non_interactive_env: bool
    has_exit_code_docs: bool
    source_files: tuple[SourceFile, ...]
    doc_files: tuple[DocFile, ...]


@dataclass(frozen=True)
class Finding:
    """Deterministic static finding emitted by CL1xx-CL4xx rules."""

    rule_id: str
    rule_name: str
    family: str
    severity: str  # high | medium | low
    confidence: str  # high | medium
    blocking: bool
    file_path: str
    line: int
    location: str
    target_symbol: str
    message: str
    snippet: str
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
