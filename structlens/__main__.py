"""Allow `python -m structlens ...` invocation."""

from structlens.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
