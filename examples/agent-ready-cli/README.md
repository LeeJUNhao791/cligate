# readyctl (Synthetic Agent-Ready CLI Fixture)

Deterministic CLI designed for safe, non-interactive AI-agent execution.

## Usage

```bash
readyctl deploy --env staging --yes --json
readyctl status --env staging --format json
readyctl --version
```

## Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Success |
| `1` | Deployment aborted or verification failed |
| `2` | Invalid arguments or missing `--yes` in non-TTY mode |
