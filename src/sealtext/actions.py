"""Optional-dependency launcher for the Qt ciphertext action surface."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from importlib.util import find_spec


def _load_action_main():
    from .ciphertext_actions import main as action_main

    return action_main


def main(argv: Sequence[str] | None = None) -> int:
    if find_spec("PySide6") is None:
        print(
            "sealtext-actions: install the optional desktop dependencies",
            file=sys.stderr,
        )
        return 3
    action_main = _load_action_main()
    return action_main(list(argv) if argv is not None else None)


if __name__ == "__main__":
    raise SystemExit(main())
