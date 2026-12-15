"""Standalone entry point for the optional, single-use Qt shield."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from .core import PlatformError
from .keyring import KeyringError, list_identities
from .runtime import disable_core_dumps

MAX_INITIAL_DRAFT = 64 * 1024


def _anchor(value: str) -> tuple[int, int, int, int]:
    try:
        parts = tuple(int(part, 10) for part in value.split(","))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("anchor must be X,Y,W,H") from exc
    if len(parts) != 4 or parts[2] < 0 or parts[3] < 0:
        raise argparse.ArgumentTypeError("anchor must be X,Y,W,H with nonnegative size")
    return parts  # type: ignore[return-value]


def _read_initial_draft() -> str:
    data = sys.stdin.buffer.read(MAX_INITIAL_DRAFT + 1)
    if len(data) > MAX_INITIAL_DRAFT or b"\x00" in data:
        raise ValueError("initial draft is oversized or contains NUL")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("initial draft is not UTF-8") from exc


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sealtext-compose",
        description="Compose in a thin private shield and output only signed ciphertext.",
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--stdout", action="store_true", help="emit one armored object (default)")
    output.add_argument("--copy", action="store_true", help="offer ciphertext clipboard delivery instead")
    parser.add_argument(
        "--focus-loss",
        choices=("mask", "cancel", "ignore"),
        default="mask",
        help="standalone behavior when the shield loses activation (default: %(default)s)",
    )
    parser.add_argument(
        "--draft-stdin",
        action="store_true",
        help="read one bounded UTF-8 initial draft from standard input",
    )
    parser.add_argument(
        "--anchor",
        type=_anchor,
        metavar="X,Y,W,H",
        help="advisory caret rectangle supplied by an invocation adapter",
    )
    args = parser.parse_args(argv)

    # This process owns its input. Do not send composition or surrounding
    # text to a desktop input-method plugin, even if configured globally.
    os.environ["QT_IM_MODULE"] = "compose"
    os.environ["QT_IM_MODULES"] = "compose"
    try:
        from PySide6.QtCore import QRect
        from PySide6.QtWidgets import QApplication
        from .shield import Composer
    except ImportError:
        print("sealtext-compose: install the optional composer dependencies", file=sys.stderr)
        return 3

    try:
        disable_core_dumps()
    except PlatformError:
        print("sealtext-compose: could not harden the private composer", file=sys.stderr)
        return 3

    try:
        recipients, signers = list_identities()
    except KeyringError:
        print("sealtext-compose: could not read the local keyring", file=sys.stderr)
        return 3
    if not recipients or not signers:
        print("sealtext-compose: need an encryption certificate and a secret signing key", file=sys.stderr)
        return 3

    try:
        initial_text = _read_initial_draft() if args.draft_stdin else ""
    except ValueError:
        print("sealtext-compose: invalid initial draft", file=sys.stderr)
        return 2

    app = QApplication.instance() or QApplication(["sealtext-compose"])
    app.setApplicationName("Sealtext Shield")
    app.setDesktopFileName("si.saya.Sealtext")
    app.setQuitOnLastWindowClosed(False)
    anchor = QRect(*args.anchor) if args.anchor is not None else None
    dialog = Composer(
        recipients,
        signers,
        copy=args.copy,
        focus_loss_policy=args.focus_loss,
        anchor=anchor,
        initial_text=initial_text,
    )
    del initial_text
    from .signal_relay import ShutdownSignalRelay

    with ShutdownSignalRelay(dialog.reject, parent=dialog):
        dialog.exec()
    if dialog.exit_code == 3:
        print("sealtext-compose: sealing failed or timed out", file=sys.stderr)
    if dialog.exit_code == 0 and not args.copy:
        try:
            sys.stdout.buffer.write(dialog.ciphertext)
            sys.stdout.buffer.flush()
        except OSError:
            return 3
    return dialog.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
