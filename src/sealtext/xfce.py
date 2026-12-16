"""Single-shot XFCE entry points. No daemon, history or synthetic input."""
import argparse
import asyncio
from io import BytesIO
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

from . import selection_dispatcher
from .core import PolicyError, SealtextError
from .envelope import _packets
from .keyring import list_certificates
from .mediator import validate_ciphertext
from .runtime import disable_core_dumps

BIN = Path(sys.prefix) / "bin"
COMPOSER = str(BIN / "sealtext-compose")
ACTIONS = str(BIN / "sealtext-actions")
CLI = str(BIN / "sealtext")
GPG = "/usr/bin/gpg"


def verify(pins, *, home=None, local=False):
    primary, *subs = (pin.upper() for pin in pins)
    certs = list_certificates(gpg_bin=GPG, homedir=home)
    cert = next((c for c in certs if c.primary_fingerprint == primary), None)
    if (not cert or sorted(subs) != sorted(k.fingerprint for k in cert.subkeys)
            or not cert.usable_encryption_keys() or (home and len(certs) != 1)):
        raise PolicyError("Certificate or subkey set does not match")
    if local and not (cert.usable_secret_signing_keys() and cert.usable_secret_encryption_keys()):
        raise PolicyError("Signing and decryption authority required")


def import_public(path, pins):
    with path.open("rb") as stream:
        data = stream.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise PolicyError("Certificate too large")
    # Binary transferable public keys only. Reject secret, compressed, embedded
    # streams and mixed imports before handing any bytes to a GnuPG home.
    tags = [tag for tag, _ in _packets(BytesIO(data))]
    if tags[:1] != [6] or any(tag not in (2, 13, 14, 17) for tag in tags[1:]):
        raise PolicyError("Expected one binary public certificate")
    command = [GPG, "--no-options", "--batch", "--no-auto-key-retrieve"]
    with tempfile.TemporaryDirectory() as home:
        subprocess.run([*command, "--homedir", home, "--no-autostart", "--import"],
                       input=data, check=True)
        verify(pins, home=home)
    subprocess.run([*command, "--import"], input=data, check=True)
    verify(pins)


async def direct(socket):
    from .desktop_mediator import ComposerSupervisor, MediatorSettings
    from .portal_shortcuts import ShortcutActivation

    supervisor = ComposerSupervisor(MediatorSettings(
        COMPOSER, None, None, "", None, fcitx_broker=socket,
    ))
    loop = asyncio.get_running_loop()
    previous = {}
    interrupted = None
    waiter = None

    def cancel(number):
        nonlocal interrupted
        if interrupted is None:
            interrupted = number
            # During spawn, let activate finish registering the private group.
            # Only cancel our wait, never the supervisor's cleanup task.
            if waiter is not None:
                waiter.cancel()

    try:
        for number in (signal.SIGTERM, signal.SIGINT):
            previous[number] = signal.getsignal(number)
            loop.add_signal_handler(number, cancel, number)
        await supervisor.activate(ShortcutActivation("", "", 0, None, {}))
        if interrupted is not None:
            return 128 + interrupted
        waiter = asyncio.shield(supervisor.wait_task)
        try:
            confirmed = await waiter
        except asyncio.CancelledError:
            if interrupted is None:
                raise
            return 128 + interrupted
        if not confirmed:
            print("Return unconfirmed. Check the target before retrying with compose.", file=sys.stderr)
            return 1
        return 0
    finally:
        try:
            await supervisor.stop()
        finally:
            for number, handler in previous.items():
                loop.remove_signal_handler(number)
                signal.signal(number, handler)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sealtext-xfce")
    commands = parser.add_subparsers(dest="action")
    for action in ("compose", "copied", "dispatch"):
        commands.add_parser(action)
    commands.add_parser("direct").add_argument("socket")
    for action in ("verify-local", "import-public"):
        command = commands.add_parser(action)
        if action == "import-public":
            command.add_argument("file", type=Path)
        command.add_argument("fingerprints", nargs="+", help="primary followed by ALL subkeys")
    args = parser.parse_args(argv)
    try:
        disable_core_dumps()
        os.environ["SEALTEXT_GPG"] = GPG
        if args.action == "verify-local":
            verify(args.fingerprints, local=True)
        elif args.action == "import-public":
            import_public(args.file, args.fingerprints)
        elif args.action == "copied":
            reader = (["/usr/bin/wl-paste", "--no-newline"] if os.getenv("WAYLAND_DISPLAY")
                      else ["/usr/bin/xclip", "-selection", "clipboard", "-out"])
            data = selection_dispatcher.read_selection(*reader, timeout=2)
            validate_ciphertext(data)
            selection_dispatcher._exec(ACTIONS, [
                "--sealtext-cli", CLI, "--composer", COMPOSER, "--gpg", GPG,
            ], data)
        elif args.action == "compose":
            os.execl(COMPOSER, COMPOSER, "--copy")
        elif args.action == "direct":
            return asyncio.run(direct(args.socket))
        else:
            return selection_dispatcher.main([
                "--composer", COMPOSER, "--actions", ACTIONS, "--sealtext-cli", CLI,
                "--gpg", GPG, "--copy", "--selection-reader", str(BIN / "sealtext-selection-witness"),
            ])
    except (OSError, ValueError, SealtextError, subprocess.SubprocessError):
        print("Sealtext refused the request or a dependency is unavailable.", file=sys.stderr)
        return 3
    return 0
