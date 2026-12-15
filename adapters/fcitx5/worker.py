#!/usr/bin/python3
"""One-shot Fcitx worker. Keep GnuPG and accessibility calls off the IM loop."""

import os
import re
import subprocess
import sys

# Sealtext 1 uses v4 primary keys. The CLI resolves these against local
# certificates, including rejecting otherwise well-formed subkey fingerprints.
FINGERPRINT = re.compile(r"[0-9A-F]{40}")
MAX_BODY = 64 * 1024
MAX_ARMOR = 128 * 1024
BEGIN = b"-----BEGIN PGP MESSAGE-----"
END = b"-----END PGP MESSAGE-----"


def check_armor(data: bytes) -> None:
    # GnuPG can accept leading/trailing material. Never replace a selection
    # containing unrelated text or more than one object.
    if (
        len(data) > MAX_ARMOR
        or not data.startswith(BEGIN)
        or not data.rstrip(b"\r\n").endswith(END)
        or data.count(BEGIN) != 1
        or data.count(END) != 1
    ):
        raise ValueError


def check_body(data: bytes) -> None:
    # Input methods cannot reliably represent NUL or commit an empty body.
    if not data or len(data) > MAX_BODY or b"\0" in data:
        raise ValueError
    data.decode("utf-8")


def command(action: str, executable: str, signer: str, target: str, recipients: str) -> list[str]:
    if not os.path.isabs(executable) or not FINGERPRINT.fullmatch(signer):
        raise ValueError
    if not target or target == "unspecified":
        raise ValueError
    args = [executable, "--gpg", "/usr/bin/gpg"]
    if action == "seal":
        members = recipients.split(",")
        if len(set(members)) != len(members) or not all(map(FINGERPRINT.fullmatch, members)):
            raise ValueError
        args.extend(["seal", "--signer", signer, f"--target={target}"])
        for member in members:
            args.extend(["--recipient", member])
        return args
    if action == "stage":  # Carry ciphertext only. Verify at the destination.
        return []
    if action not in ("commit", "insert", "reveal", "copy"):
        raise ValueError
    return args + [
        "open", "--stdout", "--expect-kind", "text",
        "--expect-issuer", signer, f"--expect-target={target}",
    ]


def main(
    action: str, executable: str, signer: str, target: str, recipients: str, program: str = ""
) -> int:
    if sys.stdout.isatty() or sys.stdin.isatty():
        return 1
    args = command(action, executable, signer, target, recipients)
    if program:
        from selection import read_selection

        selection = read_selection(program)
        data = selection[-1]
    else:
        data = sys.stdin.buffer.read(MAX_ARMOR + 1)

    if action == "seal":
        check_body(data)
    else:
        check_armor(data)
    if args:
        result = subprocess.run(args, input=data, capture_output=True, check=True, timeout=25)
        # A successful open can still warn about a recipient mismatch or an
        # indeterminate comparison. Do not silently drop it or release the body.
        if result.stderr:
            return 2
        data = result.stdout
        if action == "seal":
            check_armor(data)
            data = data.rstrip(b"\r\n")  # Avoid inserting a new line after the armor.
        else:
            check_body(data)

    if program and read_selection(program) != selection:
        return 1
    sys.stdout.buffer.write(data)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(*sys.argv[1:]))
    except Exception:
        # Never pass content, accessibility details or GnuPG diagnostics to IM logs.
        sys.exit(1)
