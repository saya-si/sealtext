"""Read the current text clipboard once for an explicit dispatch invocation.

This is not a monitor.  It owns no history and emits at most one bounded value
on stdout so ``sealtext-dispatch`` can classify it as a private draft or one
exact Sealtext object.
"""

from __future__ import annotations

import argparse
import os
from collections.abc import Sequence
from pathlib import Path

from .runtime import TerminationRequested, disable_core_dumps, termination_boundary
from .selection_dispatcher import DEFAULT_TIMEOUT, read_selection


def _absolute_executable(value: str | None) -> str | None:
    if value is None:
        return None
    path = Path(value)
    if path.is_absolute() and path.is_file() and os.access(path, os.X_OK):
        return str(path)
    return None


def clipboard_command(
    *,
    wayland_display: str | None,
    x_display: str | None,
    wl_paste: str | None = "/usr/bin/wl-paste",
    xclip: str | None = "/usr/bin/xclip",
) -> tuple[str, ...] | None:
    """Choose one native one-shot text-clipboard reader, never a watcher."""
    if wayland_display:
        program = _absolute_executable(wl_paste)
        if program:
            return (
                program,
                "--type",
                "text/plain;charset=utf-8",
                "--no-newline",
            )
    if x_display:
        program = _absolute_executable(xclip)
        if program:
            return (program, "-selection", "clipboard", "-out")
    return None


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="sealtext-clipboard-read",
        description="Emit the current text clipboard once, without monitoring it.",
    )
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    args = parser.parse_args(argv)
    if not 0.05 <= args.timeout <= 5.0:
        parser.error("--timeout must be between 0.05 and 5 seconds")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        with termination_boundary():
            disable_core_dumps()
            command = clipboard_command(
                wayland_display=os.environ.get("WAYLAND_DISPLAY"),
                x_display=os.environ.get("DISPLAY"),
            )
            if command is None:
                return 1
            data = read_selection(command[0], *command[1:], timeout=args.timeout)
            if not data:
                return 1
            os.write(1, data)
            return 0
    except (OSError, TerminationRequested):
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
