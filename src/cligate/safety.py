"""Fail-closed safety guards, bounded repo discovery, create-only outputs, and mandatory redaction."""

from __future__ import annotations

from functools import lru_cache
import hashlib
import os
from pathlib import Path
import re
import stat
from typing import Any

from cligate.errors import InputError
from cligate.models import DocFile, SourceFile

DEFAULT_MAX_FILES = 500
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per file
DEFAULT_MAX_TOTAL_BYTES = 16 * 1024 * 1024  # 16 MiB cumulative read cap
DEFAULT_MAX_HELP_TOKENS = 1500

SOURCE_EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".go": "go",
    ".rs": "rust",
}

MANIFEST_NAMES: frozenset[str] = frozenset({"pyproject.toml", "package.json", "Cargo.toml", "go.mod"})

_VCS_AND_BUILD_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "ENV",
        ".conda",
        "dist",
        "build",
        ".eggs",
        ".tox",
        ".nox",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "target",
        "vendor",
        ".next",
        ".nuxt",
        ".vercel",
        ".netlify",
        "htmlcov",
    }
)

# Relative subdirectories excluded from production CLI surface analysis when scanning a full repo root.
_NON_PROD_SUBDIRS: frozenset[str] = frozenset(
    {
        "tests",
        "test",
        "__tests__",
        "spec",
        "specs",
        "examples",
        "example",
        "fixtures",
        "testdata",
        "benchmarks",
        "bench",
    }
)

_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

# File URI patterns pointing at user home directories (mixed slashes & URL-encoded slashes)
_FILE_URI_HOME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)file://(?:localhost)?(?:/+)?[A-Za-z]:(?:[\\/]|%5[Cc]|%2[Ff])"
        r"Users(?:[\\/]|%5[Cc]|%2[Ff])[^\\/\s\"',;<>|)\]`]+"
    ),
    re.compile(
        r"(?i)file://(?:localhost)?(?:/+)?[A-Za-z]:(?:[\\/]|%5[Cc]|%2[Ff])"
        r"Documents and Settings(?:[\\/]|%5[Cc]|%2[Ff])[^\\/\s\"',;<>|)\]`]+"
    ),
    re.compile(r"(?i)file://(?:localhost)?/+?(?:Users|home)/[^\\/\s\"',;<>|)\]`]+"),
)

_FILE_URI_FALLBACK_RE = re.compile(r"(?i)file://[^\s\"',;<>|)\]`]+")

# Mixed-slash and escaped-backslash safe host user-home path patterns (Windows + macOS + Linux).
_HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s\"',;<>|)\]`]+"),
    re.compile(r"(?i)[A-Za-z]:[\\/]+Documents and Settings[\\/]+[^\\/\s\"',;<>|)\]`]+"),
    re.compile(r"(?<![A-Za-z0-9._-])/Users/[^\\/\s\"',;<>|)\]`]+"),
    re.compile(r"(?<![A-Za-z0-9._-])/home/[^\\/\s\"',;<>|)\]`]+"),
)

# Secret prefixes (OpenAI/Anthropic, GitHub, GitLab, AWS, Google, HuggingFace, Slack, npm, PyPI)
SECRET_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9-])("
    r"github_pat_[A-Za-z0-9_]{6,}|"
    r"gh[pousr]_[A-Za-z0-9_]{6,}|"
    r"glpat-[A-Za-z0-9_-]{6,}|"
    r"sk-[A-Za-z0-9._-]{6,}|"
    r"npm_[A-Za-z0-9]{12,}|"
    r"pypi-AgEI[A-Za-z0-9_-]{10,}|"
    r"hf_[A-Za-z0-9]{8,}|"
    r"AKIA[0-9A-Z]{8,}|"
    r"ASIA[0-9A-Z]{8,}|"
    r"AIza[0-9A-Za-z_-]{8,}|"
    r"xox[baprs]-[0-9A-Za-z-]{6,}"
    r")(?![A-Za-z0-9_-])"
)

BEARER_TOKEN_RE = re.compile(
    r"(?i)\bBearer\s+(?!<REDACTED_SECRET>)(?!<TOKEN>)(?!\$\{?[A-Za-z_])"
    r"(?:eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?|[A-Za-z0-9._~+/=-]{12,})"
)

STANDALONE_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9._-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}(?![A-Za-z0-9._-])"
)

DB_URL_PASSWORD_RE = re.compile(
    r"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|ftp|sftp)"
    r"://[^/\s:@\"'`]+:)"
    r"(?!<REDACTED_SECRET>)(?!<PASSWORD>)(?!\$\{?[A-Za-z_])"
    r"([^/\s@\"'`]{3,})(@[^\s\"'`]+)"
)

PEM_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
)

PEM_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
)


def is_invisible_or_bidi_codepoint(cp: int) -> bool:
    """Return True if Unicode codepoint is invisible zero-width, BiDi override, or Unicode Tag."""
    return (
        (0x200B <= cp <= 0x200F)
        or (0x202A <= cp <= 0x202E)
        or (0x2060 <= cp <= 0x2064)
        or (0x2066 <= cp <= 0x2069)
        or (cp == 0xFEFF)
        or (0xE0000 <= cp <= 0xE007F)
    )


def escape_invisible_chars(text: str) -> str:
    """Replace invisible/BiDi Unicode control characters with visible `<U+XXXX>` markers."""
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if is_invisible_or_bidi_codepoint(cp):
            out.append(f"<U+{cp:04X}>")
        else:
            out.append(ch)
    return "".join(out)


@lru_cache(maxsize=1)
def _runtime_home_regex() -> re.Pattern[str] | None:
    """Compile a mixed-slash-safe regex matching the current runtime user home path."""
    try:
        home = Path.home()
    except RuntimeError:
        return None
    raw = str(home).rstrip("\\/")
    if len(raw) < 4:
        return None
    parts = [p for p in re.split(r"[\\/]+", raw) if p]
    if not parts:
        return None
    prefix = r"[\\/]" if raw.startswith(("/", "\\")) else ""
    pattern_str = prefix + r"[\\/]+".join(re.escape(part) for part in parts)
    flags = re.IGNORECASE if os.name == "nt" else 0
    return re.compile(pattern_str, flags)


def redact_host_paths(text: str) -> str:
    """Replace OS user home paths (mixed slashes + file:// URIs) with `<USER_HOME>`."""
    out = text
    for pattern in _FILE_URI_HOME_PATTERNS:
        out = pattern.sub("<USER_HOME>", out)
    out = _FILE_URI_FALLBACK_RE.sub("<USER_HOME>", out)
    runtime_re = _runtime_home_regex()
    if runtime_re is not None:
        out = runtime_re.sub("<USER_HOME>", out)
    for pattern in _HOST_PATH_PATTERNS:
        out = pattern.sub("<USER_HOME>", out)
    return out


def scrub_secrets(text: str) -> str:
    """Replace recognized secret prefixes, Bearer tokens, DB URL passwords, and PEM keys with `<REDACTED_SECRET>`."""
    if len(text) < 8:
        return text
    out = PEM_PRIVATE_KEY_BLOCK_RE.sub("<REDACTED_SECRET>", text)
    out = PEM_PRIVATE_KEY_HEADER_RE.sub("<REDACTED_SECRET>", out)
    out = DB_URL_PASSWORD_RE.sub(r"\1<REDACTED_SECRET>\3", out)
    out = SECRET_PREFIX_RE.sub("<REDACTED_SECRET>", out)
    out = BEARER_TOKEN_RE.sub("Bearer <REDACTED_SECRET>", out)
    out = STANDALONE_JWT_RE.sub("<REDACTED_SECRET>", out)
    return out


def redact_text(text: str, scrub_secret_tokens: bool = True) -> str:
    """Deterministically redact host user paths, file:// URIs, invisible BiDi chars, and secrets."""
    out = escape_invisible_chars(text)
    out = redact_host_paths(out)
    if scrub_secret_tokens:
        out = scrub_secrets(out)
    return out


def redact_data(value: Any, scrub_secret_tokens: bool = True) -> Any:
    """Recursively redact strings in JSON-compatible Python data structures."""
    if isinstance(value, str):
        return redact_text(value, scrub_secret_tokens=scrub_secret_tokens)
    if isinstance(value, list):
        return [redact_data(item, scrub_secret_tokens=scrub_secret_tokens) for item in value]
    if isinstance(value, dict):
        return {
            (redact_text(k, scrub_secret_tokens=scrub_secret_tokens) if isinstance(k, str) else k): redact_data(
                v, scrub_secret_tokens=scrub_secret_tokens
            )
            for k, v in value.items()
        }
    return value


def format_display_path(path: Path | str) -> str:
    """Format a path safely for CLI output and reports with host-path & secret redaction."""
    raw = path.as_posix() if isinstance(path, Path) else str(path).replace("\\", "/")
    return redact_text(raw, scrub_secret_tokens=True)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def estimate_tokens(text: str) -> int:
    """Deterministic token estimate (`ceil(chars / 4)`, or 0 for whitespace-only text)."""
    if not text.strip():
        return 0
    return max(1, (len(text) + 3) // 4)


def is_symlink_or_reparse_point(path: Path) -> bool:
    """Return True if path is a POSIX symlink or Windows reparse point/junction."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _WIN_REPARSE_ATTR)


def reject_path_traversal(raw_path: str | Path, label: str = "path") -> Path:
    """Reject empty strings, NUL bytes, and explicit `..` traversal components."""
    text = str(raw_path)
    if not text or "\x00" in text:
        raise InputError("E_PATH_TRAVERSAL", f"Invalid empty or NUL-containing {label}.")
    segments = [seg for seg in re.split(r"[\\/]+", text) if seg]
    if ".." in segments:
        raise InputError(
            "E_PATH_TRAVERSAL",
            f"Refusing path traversal (`..`) in {label}: {format_display_path(text)}",
        )
    return Path(text)


def check_not_symlink(path: Path, label: str = "path") -> None:
    """Reject symlinks and Windows reparse points/junctions explicitly."""
    if is_symlink_or_reparse_point(path):
        raise InputError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for {label}: {format_display_path(path)}",
        )


def check_realpath_contained(root_real: Path, candidate: Path, label: str) -> None:
    """Verify resolved candidate path stays strictly within root_real."""
    try:
        cand_real = Path(os.path.realpath(candidate))
        cand_real.relative_to(root_real)
    except (OSError, ValueError) as exc:
        raise InputError(
            "E_SYMLINK_REJECTED",
            f"Refusing path escaping scan root for {label}: {format_display_path(candidate)}",
        ) from exc


def read_regular_utf8_file(
    path: Path,
    *,
    max_file_bytes: int,
    label: str = "file",
) -> tuple[bytes, str, str]:
    """Read a bounded regular non-symlink UTF-8 file, returning (bytes, text, sha256)."""
    check_not_symlink(path, label=label)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise InputError(
            "E_FILE_UNREADABLE",
            f"Cannot stat {label} {format_display_path(path)}: {exc}",
        ) from exc
    if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR):
        raise InputError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for {label}: {format_display_path(path)}",
        )
    if not stat.S_ISREG(st.st_mode):
        raise InputError(
            "E_FILE_UNREADABLE",
            f"Expected regular file for {label}: {format_display_path(path)}",
        )
    if st.st_size > max_file_bytes:
        raise InputError(
            "E_FILE_TOO_LARGE",
            f"{label.capitalize()} exceeds --max-file-bytes ({st.st_size} > {max_file_bytes}): "
            f"{format_display_path(path)}",
        )
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_file_bytes + 1)
    except OSError as exc:
        raise InputError(
            "E_FILE_UNREADABLE",
            f"Cannot read {label} {format_display_path(path)}: {exc}",
        ) from exc
    if len(data) > max_file_bytes:
        raise InputError(
            "E_FILE_TOO_LARGE",
            f"{label.capitalize()} exceeds --max-file-bytes ({max_file_bytes}): {format_display_path(path)}",
        )
    if b"\x00" in data:
        raise InputError(
            "E_FILE_UNREADABLE",
            f"Refusing binary/NUL-byte {label}: {format_display_path(path)}",
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(
            "E_FILE_UNREADABLE",
            f"{label.capitalize()} is not valid UTF-8 ({exc.reason}): {format_display_path(path)}",
        ) from exc
    if text.startswith("\ufeff"):
        text = text[1:]
    return data, text, sha256_bytes(data)


def _classify_doc(rel_posix: str) -> str | None:
    """Return doc kind if rel_posix is a target README/agent/docs Markdown file."""
    lower = rel_posix.lower()
    if not (lower.endswith(".md") or lower.endswith(".markdown")):
        return None
    parts = lower.split("/")
    fname = parts[-1]
    if len(parts) == 1:
        if fname.startswith("readme"):
            return "readme"
        if fname == "agents.md":
            return "agents"
        if fname == "claude.md":
            return "claude"
        if fname == "skill.md":
            return "skill"
        return None
    if parts[0] == "docs":
        return "docs"
    if fname in {"agents.md", "claude.md", "skill.md"}:
        return fname.split(".")[0]
    return None


def collect_repo_inputs(
    raw_target: str | Path,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> tuple[Path, str, dict[str, tuple[str, str, int]], list[SourceFile], list[DocFile], int]:
    """Validate target directory (or single source file) and collect bounded read-only CLI inputs.

    Returns:
      (target_path, target_kind, manifests, source_files, doc_files, total_bytes_read)
      where manifests maps rel_path -> (text, sha256, size_bytes).
    """
    if max_files <= 0:
        raise InputError("E_INVALID_ARGS", f"--max-files must be positive, got {max_files}.")
    if max_file_bytes <= 0:
        raise InputError("E_INVALID_ARGS", f"--max-file-bytes must be positive, got {max_file_bytes}.")

    target_path = reject_path_traversal(raw_target, label="scan target")
    check_not_symlink(target_path, label="scan target")

    if not os.path.lexists(target_path):
        raise InputError("E_PATH_NOT_FOUND", f"Missing scan target: {format_display_path(target_path)}")

    try:
        st = os.lstat(target_path)
    except OSError as exc:
        raise InputError(
            "E_FILE_UNREADABLE",
            f"Cannot stat scan target {format_display_path(target_path)}: {exc}",
        ) from exc

    if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR):
        raise InputError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for scan target: {format_display_path(target_path)}",
        )

    if stat.S_ISREG(st.st_mode):
        ext = target_path.suffix.lower()
        lang = SOURCE_EXTENSIONS.get(ext)
        if lang is None:
            raise InputError(
                "E_UNSUPPORTED_TARGET",
                f"Unsupported scan file `{format_display_path(target_path)}`. "
                "Provide a repository directory or a supported CLI source file (.py/.js/.ts/.go/.rs).",
            )
        raw, text, digest = read_regular_utf8_file(
            target_path,
            max_file_bytes=max_file_bytes,
            label="source file",
        )
        sf = SourceFile(
            rel_path=target_path.name,
            language=lang,
            sha256=digest,
            size_bytes=len(raw),
            text=text,
        )
        return target_path, "source_file", {}, [sf], [], len(raw)

    if not stat.S_ISDIR(st.st_mode):
        raise InputError(
            "E_UNSUPPORTED_TARGET",
            f"Expected a directory or supported CLI source file: {format_display_path(target_path)}",
        )

    root_real = Path(os.path.realpath(target_path))
    manifests: dict[str, tuple[str, str, int]] = {}
    source_files: list[SourceFile] = []
    doc_files: list[DocFile] = []
    files_read = 0
    total_bytes = 0

    def _charge_budget(raw_len: int) -> None:
        nonlocal files_read, total_bytes
        if files_read >= max_files:
            raise InputError(
                "E_TOO_MANY_FILES",
                f"Scan target exceeds --max-files ({max_files}). Narrow the scan directory.",
            )
        if total_bytes + raw_len > max_total_bytes:
            raise InputError(
                "E_TOTAL_BYTES_EXCEEDED",
                f"Cumulative input size exceeds safety cap ({max_total_bytes} bytes).",
            )
        files_read += 1
        total_bytes += raw_len

    stack: list[Path] = [target_path]
    while stack:
        cur = stack.pop()
        check_not_symlink(cur, label="directory")
        check_realpath_contained(root_real, cur, label="directory")
        try:
            entries = sorted(os.listdir(cur))
        except OSError as exc:
            raise InputError(
                "E_FILE_UNREADABLE",
                f"Cannot list directory {format_display_path(cur)}: {exc}",
            ) from exc

        subdirs: list[Path] = []
        for name in entries:
            if name in _VCS_AND_BUILD_SKIP_DIRS:
                continue
            cpath = cur / name
            rel = cpath.relative_to(target_path).as_posix()
            # Reject symlinks/reparse points encountered anywhere inside scanned tree.
            check_not_symlink(cpath, label=f"entry `{rel}`")
            check_realpath_contained(root_real, cpath, label=f"entry `{rel}`")
            try:
                cst = os.lstat(cpath)
            except OSError as exc:
                raise InputError(
                    "E_FILE_UNREADABLE",
                    f"Cannot stat entry {format_display_path(cpath)}: {exc}",
                ) from exc

            if stat.S_ISDIR(cst.st_mode):
                if name.lower() in _NON_PROD_SUBDIRS:
                    continue
                if name.startswith(".") and name not in {".github"}:
                    continue
                subdirs.append(cpath)
                continue

            if not stat.S_ISREG(cst.st_mode):
                continue

            # 1. Root manifest files
            if cur == target_path and name in MANIFEST_NAMES:
                raw, text, digest = read_regular_utf8_file(
                    cpath,
                    max_file_bytes=max_file_bytes,
                    label=f"manifest `{rel}`",
                )
                _charge_budget(len(raw))
                manifests[rel] = (text, digest, len(raw))
                continue

            # 2. Documentation & agent instruction files
            doc_kind = _classify_doc(rel)
            if doc_kind is not None:
                raw, text, digest = read_regular_utf8_file(
                    cpath,
                    max_file_bytes=max_file_bytes,
                    label=f"doc file `{rel}`",
                )
                _charge_budget(len(raw))
                doc_files.append(
                    DocFile(
                        rel_path=rel,
                        doc_kind=doc_kind,
                        sha256=digest,
                        size_bytes=len(raw),
                        text=text,
                    )
                )
                continue

            # 3. Supported CLI source files (skip hidden dotfiles like .eslintrc.js)
            if name.startswith("."):
                continue
            ext = cpath.suffix.lower()
            lang = SOURCE_EXTENSIONS.get(ext)
            if lang is not None:
                raw, text, digest = read_regular_utf8_file(
                    cpath,
                    max_file_bytes=max_file_bytes,
                    label=f"source file `{rel}`",
                )
                _charge_budget(len(raw))
                source_files.append(
                    SourceFile(
                        rel_path=rel,
                        language=lang,
                        sha256=digest,
                        size_bytes=len(raw),
                        text=text,
                    )
                )

        for sd in reversed(subdirs):
            stack.append(sd)

    source_files.sort(key=lambda s: s.rel_path)
    doc_files.sort(key=lambda d: d.rel_path)
    return target_path, "directory", manifests, source_files, doc_files, total_bytes


def check_safe_parent(path: Path, label: str = "output") -> None:
    """Ensure the immediate parent is not a symlink/reparse point and not an existing file."""
    parent = path.parent
    if is_symlink_or_reparse_point(parent):
        raise InputError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point parent directory for {label}: {format_display_path(parent)}",
        )
    if parent.exists() and not parent.is_dir():
        raise InputError(
            "E_OUTPUT_PARENT_INVALID",
            f"Output parent exists and is not a directory: {format_display_path(parent)}",
        )


def preflight_output_dir(raw_path: str | Path) -> Path:
    """Validate --out directory path before scanning so existing/unsafe paths fail closed with exit 2."""
    path = reject_path_traversal(raw_path, label="output directory")
    check_not_symlink(path, label="output directory")
    check_safe_parent(path, label="output directory")
    if os.path.lexists(path):
        raise InputError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output path: {format_display_path(path)}",
        )
    return path


def create_output_dir(raw_path: str | Path) -> Path:
    """Create a brand-new output directory; refuses traversal, symlinks, or any existing path."""
    path = preflight_output_dir(raw_path)
    try:
        path.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise InputError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output path: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise InputError(
            "E_OUTPUT_CREATE_FAILED",
            f"Failed to create directory {format_display_path(path)}: {exc}",
        ) from exc
    return path


def write_create_only_file(path: Path, content: str) -> Path:
    """Write a brand-new UTF-8 file safely; refuses existing files and symlinks."""
    check_not_symlink(path, label="output file")
    check_safe_parent(path, label="output file")

    if os.path.lexists(path):
        raise InputError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file: {format_display_path(path)}",
        )

    if path.parent and not path.parent.exists():
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise InputError(
                "E_OUTPUT_CREATE_FAILED",
                f"Failed to create parent directory {format_display_path(path.parent)}: {exc}",
            ) from exc

    payload = content.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        fd = os.open(str(path), flags, 0o644)
    except FileExistsError as exc:
        raise InputError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise InputError(
            "E_OUTPUT_WRITE_FAILED",
            f"Failed to create {format_display_path(path)}: {exc}",
        ) from exc

    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
    except OSError as exc:
        raise InputError(
            "E_OUTPUT_WRITE_FAILED",
            f"Failed to write {format_display_path(path)}: {exc}",
        ) from exc

    return path
