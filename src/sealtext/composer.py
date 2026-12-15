"""Standalone entry point for the optional, single-use Qt composer."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from .keyring import KeyringError, list_identities


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sealtext-compose",
        description="Compose privately and output only signed, encrypted Sealtext.",
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--stdout", action="store_true", help="emit one armored object (default)")
    output.add_argument("--copy", action="store_true", help="offer ciphertext clipboard delivery instead")
    args = parser.parse_args(argv)

    # This process owns its input. Do not send composition or surrounding
    # text to a desktop input-method plugin, even if configured globally.
    os.environ["QT_IM_MODULE"] = "compose"
    os.environ["QT_IM_MODULES"] = "compose"
    try:
        from PySide6.QtWidgets import QApplication
        from .shield import Composer
    except ImportError:
        print("sealtext-compose: install the optional composer dependencies", file=sys.stderr)
        return 3

    try:
        recipients, signers = list_identities()
    except KeyringError:
        print("sealtext-compose: could not read the local keyring", file=sys.stderr)
        return 3
    if not recipients or not signers:
        print("sealtext-compose: need an encryption certificate and a secret signing key", file=sys.stderr)
        return 3

    app = QApplication.instance() or QApplication(["sealtext-compose"])
    app.setQuitOnLastWindowClosed(False)
    dialog = Composer(recipients, signers, copy=args.copy)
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
