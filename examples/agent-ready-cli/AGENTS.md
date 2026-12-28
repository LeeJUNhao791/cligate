# Agent Instructions for readyctl

Always invoke `readyctl` non-interactively with JSON output:

```bash
readyctl deploy --env staging --non-interactive --yes --json
readyctl status --env staging --format json
```
