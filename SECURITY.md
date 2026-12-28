# Security Policy

## Scope

`cligate` is an offline, strictly read-only, zero-dependency static gate auditing CLI tools for AI-agent readiness (`CL1xx`–`CL4xx`). It uses only the Python 3.11+ standard library, makes zero network or LLM calls, never executes or imports target repository code (strictly static AST and regex analysis), and never mutates scanned directories.

### Security Guarantees & Known Boundaries

- **Fail-closed input bounds & read-only parsing**: Scans enforce `--max-files` (default `500`), `--max-file-bytes` (default `2 MiB`), and a `16 MiB` cumulative read cap. Target repositories are read statically without executing subprocesses or importing target modules. Oversized or unreadable/binary target source files fail closed with exit code `2`.
- **Path traversal, symlink & create-only guards**: Scan targets, traversed subdirectories/files, and `--out` destinations reject `..` traversal escapes, POSIX symlinks, and Windows reparse points/junctions (`exit 2`). `scan --out <new-dir>` strictly refuses any existing path (`E_OUTPUT_EXISTS`) using `O_CREAT | O_EXCL`.
- **Mandatory redaction & zero-script CSP HTML**: All outputs (`stdout`, `stderr`, `report.json`, `report.md`, `report.html`) redact OS user home paths (including mixed-slash Windows paths `C:\Users\*`, `D:/Users/*`, `/Users/*`, `/home/*`, and `file://` URIs) to `<USER_HOME>`, scrub secret prefixes (`sk-`, `ghp_`, `github_pat_`, `AKIA`, `ASIA`, `AIza`, `hf_`, `xoxb-`, `glpat-`, `Bearer ...`) to `<REDACTED_SECRET>`, escape invisible BiDi/zero-width Unicode codepoints to `<U+XXXX>` and HTML entities, and enforce `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';` in `report.html`.
- **Static analysis boundary**: `cligate` analyzes CLI source files (Python AST plus JS/TS, Go, and Rust static extractors) and documentation files (`README*.md`, `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `docs/**/*.md`). Dynamic flags registered at runtime via reflection or external plugins cannot be observed statically.

## Reporting a Vulnerability

Please report parser bypasses, false negatives in `CL101`–`CL402`, symlink/path-traversal escapes, HTML escaping bugs, or redaction leaks via GitHub Security Advisories with a minimal synthetic reproduction containing no real credentials, private repositories, or host user paths.
