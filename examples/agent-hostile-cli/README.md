# shipctl (Synthetic Agent-Hostile Fixture)

Synthetic CLI fixture intentionally containing code-to-doc flag and subcommand drift for `cligate`.

## Usage

```bash
# Drifted flags (--auto-approve and --output-json do not exist in src/shipctl/cli.py)
shipctl deploy --env staging --auto-approve --output-json

# Drifted subcommand (rollback does not exist in src/shipctl/cli.py)
shipctl rollback --env prod --no-color
```
