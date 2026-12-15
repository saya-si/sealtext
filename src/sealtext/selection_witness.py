"""Emit one live, focused desktop text selection for explicit Ctrl+E dispatch.

AT-SPI supplies liveness and focus authority. Wayland primary selection is used
only as an exact-byte cross-check; stale primary-selection bytes are never
accepted without a current accessible selection.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path

from .core import PlatformError
from .runtime import disable_core_dumps
from .selection_dispatcher import DEFAULT_TIMEOUT, MAX_SELECTION, read_selection


def choose_witness_bytes(accessible_text: str, primary: bytes) -> bytes | None:
    try:
        accessible = accessible_text.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if (
        not accessible
        or len(accessible) > MAX_SELECTION
        or b"\x00" in accessible
    ):
        return None
    if (
        primary
        and len(primary) <= MAX_SELECTION
        and b"\x00" not in primary
        and primary == accessible
    ):
        return primary
    return accessible


def _default_atspi_address() -> str | None:
    address = os.environ.get("AT_SPI_BUS_ADDRESS")
    if address:
        return address
    path = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")) / "at-spi" / "bus"
    if path.exists():
        return f"unix:path={path}"
    return None


def one_selection(
    values: list[str], *, traversal_complete: bool = True
) -> str | None:
    # Authority is a selected range, not merely its byte value. Two focused
    # ranges containing identical text remain ambiguous. A truncated tree is
    # also ambiguous because another selected range may remain unvisited.
    if not traversal_complete:
        return None
    return values[0] if len(values) == 1 else None


def focused_selection(*, maximum_nodes: int = 4096) -> str | None:
    address = _default_atspi_address()
    if address is None:
        return None
    os.environ["AT_SPI_BUS_ADDRESS"] = address
    os.environ.setdefault("NO_AT_BRIDGE", "0")

    try:
        import pyatspi
    except ImportError:
        return None

    try:
        desktop = pyatspi.Registry.getDesktop(0)
    except Exception:
        return None
    if desktop is None or desktop.childCount < 0:
        return None

    selections: list[str] = []
    stack = [desktop]
    visited = 0
    while stack and visited < maximum_nodes:
        obj = stack.pop()
        visited += 1
        try:
            state = obj.getState()
            is_focused = state.contains(pyatspi.STATE_FOCUSED)
            is_defunct = state.contains(pyatspi.STATE_DEFUNCT)
            protected_state = getattr(pyatspi, "STATE_PROTECTED", None)
            is_protected = bool(
                protected_state is not None and state.contains(protected_state)
            )
            password_role = getattr(pyatspi, "ROLE_PASSWORD_TEXT", None)
            is_password = bool(
                password_role is not None and obj.getRole() == password_role
            )
        except Exception:
            continue
        if is_focused and not is_defunct and not is_protected and not is_password:
            try:
                text = obj.queryText()
                count = text.getNSelections()
                for index in range(count):
                    start, end = text.getSelection(index)
                    lower, upper = sorted((start, end))
                    if lower != upper:
                        if upper - lower > MAX_SELECTION:
                            return None
                        value = text.getText(lower, upper)
                        if value:
                            selections.append(value)
            except (NotImplementedError, RuntimeError):
                pass
            except Exception:
                pass
        try:
            count = max(0, obj.childCount)
            if count > maximum_nodes:
                return None
            for index in range(count - 1, -1, -1):
                child = obj.getChildAtIndex(index)
                if child is not None:
                    stack.append(child)
        except Exception:
            continue

    return one_selection(selections, traversal_complete=not stack)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="sealtext-selection-witness",
        description="Emit one current focused selection, or no bytes when none is provable.",
    )
    parser.add_argument("--primary-reader", default=shutil.which("wl-paste"))
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--maximum-nodes", type=int, default=4096)
    args = parser.parse_args(argv)
    if args.primary_reader:
        path = Path(args.primary_reader)
        if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
            parser.error("--primary-reader must be an absolute executable file")
    if not 0.05 <= args.timeout <= 5.0:
        parser.error("--timeout must be between 0.05 and 5 seconds")
    if not 64 <= args.maximum_nodes <= 32768:
        parser.error("--maximum-nodes must be between 64 and 32768")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        disable_core_dumps()
    except PlatformError:
        return 3

    selected = focused_selection(maximum_nodes=args.maximum_nodes)
    if selected is None:
        return 1
    primary = b""
    if args.primary_reader:
        primary = read_selection(
            args.primary_reader,
            "--primary",
            "--no-newline",
            timeout=args.timeout,
        )
    data = choose_witness_bytes(selected, primary)
    if data is None:
        return 1
    try:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except OSError:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
