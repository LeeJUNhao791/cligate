---
name: Bug report
about: Report a reproducible CLI parser bug, false positive/negative, or safety issue in cligate
title: "[bug] "
labels: bug
---

## Summary
A concise description of the unexpected behavior.

## Minimal Synthetic Reproduction
Provide a minimal synthetic CLI source / docs snippet (no real secrets, private repos, or host user paths) and the exact `cligate` command:

```bash
PYTHONPATH=src python -B -m cligate scan ...
```

## Expected vs Actual Behavior
- **Expected** (including exit code `0` / `1` / `2` and rule IDs `CL101`–`CL402`):
- **Actual**:

## Environment
- OS:
- Python version:
- `cligate --version`:
