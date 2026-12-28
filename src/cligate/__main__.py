"""Module execution entrypoint for `python -m cligate`."""

from __future__ import annotations

from cligate.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
