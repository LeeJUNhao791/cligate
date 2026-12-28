---
name: Feature request
about: Suggest a new CLI AI-agent readiness rule, framework parser, or reporting improvement aligned with cligate's zero-dependency design
title: "[feat] "
labels: enhancement
---

## Problem Statement
Describe the CLI AI-agent readiness gap (TTY deadlocks, stdout pollution, code-to-doc flag/subcommand drift, or `--help` token bloat).

## Proposed CLI / Rule Design
Include proposed rule ID (`CL1xx` / `CL2xx` / `CL3xx` / `CL4xx`), severity, exit codes (`0` / `1` / `2`), and remediation guidance.

## Scope Check
- [ ] Works 100% offline with Python 3.11+ standard library only (zero pip runtime deps).
- [ ] Never executes or imports target repository code (strictly static AST/regex analysis).
- [ ] Preserves fail-closed path/symlink/size bounds, create-only `--out` safety, and `<USER_HOME>` + `<REDACTED_SECRET>` redaction.
- [ ] Includes synthetic unit tests with zero real credentials or private repositories.
