"""Allow `python -m reconone`."""
from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
