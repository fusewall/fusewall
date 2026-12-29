"""Allow running FuseWall via `python -m fusewall -- <cmd>`."""

from fusewall.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
