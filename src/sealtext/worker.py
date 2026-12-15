"""Private-session trampoline for one desktop sealing transaction."""

from __future__ import annotations

import sys
from collections.abc import Sequence

from .core import PlatformError
from .runtime import exec_program, exec_sealtext_cli


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments:
        print("sealtext-worker: missing CLI operation", file=sys.stderr)
        return 2
    try:
        if arguments[0] == "--program":
            if len(arguments) < 3 or arguments[2] != "--":
                print("sealtext-worker: expected --program ABSOLUTE -- ARG...", file=sys.stderr)
                return 2
            exec_program(arguments[1], arguments[3:])
        else:
            exec_sealtext_cli(arguments)
    except PlatformError as exc:
        print(f"sealtext-worker: {exc}", file=sys.stderr)
        return 6
    return 6  # os.execv never returns on success.


if __name__ == "__main__":
    raise SystemExit(main())
