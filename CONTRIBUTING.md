# Contributing to cligate

Thank you for helping audit CLI tools for AI-agent readiness — catching interactive TTY prompt deadlocks (`CL1xx`), non-TTY stdout pollution and missing structured output contracts (`CL2xx`), code-to-doc `--flag` and subcommand hallucination drift (`CL3xx`), and `--help` token budget bloat (`CL4xx`).

## Ground Rules

1. **Zero third-party runtime dependencies**: keep `src/cligate/` and `examples/run_demo.py` strictly on the Python 3.11+ standard library (`dependencies = []` in `pyproject.toml`).
2. **100% offline & strictly read-only static analysis**: `cligate` must never execute or import target repository code, invoke LLMs, make network calls, or mutate scanned repositories.
3. **Fail-closed safety guards**: enforce `--max-files` and `--max-file-bytes`, reject `..` path traversal, POSIX symlinks, Windows reparse points/junctions, and oversized/binary inputs (`exit 2`), and keep `--out` strictly create-only (`E_OUTPUT_EXISTS`).
4. **Mandatory redaction & synthetic fixtures**: never commit real host paths, live credentials, or private repositories in `examples/` or `tests/`. Keep fixtures minimal, synthetic (`.invalid` domains), and reproducible.

## Running Verification Locally

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```
