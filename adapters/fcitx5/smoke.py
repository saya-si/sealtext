#!/usr/bin/python3
"""Exercise the installed module, CLI and GnuPG on a private D-Bus without a display."""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from gi.repository import Gio, GLib

SERVICE = "org.fcitx.Fcitx5"
CONTEXT = "org.fcitx.Fcitx.InputContext1"
SURROUNDING = 1 << 6
CTRL_ALT_SHIFT = 4 | 8 | 1


def exercise(bus: Gio.DBusConnection, cli: str, primaries: list[str]) -> None:
    def call(path, interface, method, args=None):
        return bus.call_sync(SERVICE, path, interface, method, args, None, 0, 3000, None).unpack()

    end = time.monotonic() + 5
    while True:
        try:
            path, _ = call(
                "/org/freedesktop/portal/inputmethod", "org.fcitx.Fcitx.InputMethod1",
                "CreateInputContext", GLib.Variant("(a(ss))", ([("program", "test")],)),
            )
            break
        except GLib.Error:
            if time.monotonic() >= end:
                raise
            time.sleep(0.05)

    def send(method, signature="()", *args):
        return call(path, CONTEXT, method, GLib.Variant(signature, args))

    def key(letter, modifiers=CTRL_ALT_SHIFT, release=False):
        return send("ProcessKeyEvent", "(uuubu)", ord(letter), 0, modifiers, release, 0)[0]

    commits = []
    bus.signal_subscribe(
        SERVICE, CONTEXT, "CommitString", path, None, 0,
        lambda *args: commits.append(args[5].unpack()[0]),
    )

    def wait(seconds=4):
        end = time.monotonic() + seconds
        while not commits and time.monotonic() < end:
            GLib.MainContext.default().iteration(False)
            time.sleep(0.01)
        return commits.pop(0) if commits else None

    send("FocusIn")
    send("SetCapability", "(t)", SURROUNDING)
    body = "測試 🔒\ufeff\nsecond line e\u0301"
    send("SetSurroundingText", "(suu)", "[" + body + "]", 1, len(body) + 1)
    assert not key("S", release=True)
    assert not key("Q")
    # Disclosure shortcuts alone never opt the user into a GUI backend.
    assert not key("R")
    assert not key("C")
    assert key("S")
    armor = wait()
    assert armor and armor.startswith("-----BEGIN PGP MESSAGE-----")
    info = json.loads(subprocess.check_output([cli, "inspect"], input=armor.encode()))
    assert info["headers"]["recipient-fingerprints"] == ",".join(sorted(primaries))
    send("SetSurroundingText", "(suu)", armor, len(armor), 0)
    assert key("J")
    assert wait() == body

    wrong_target = subprocess.check_output(
        [cli, "seal", "--signer", primaries[0], "--recipient", primaries[0], "--target", "other"],
        input=body.encode(),
    ).decode()
    send("SetSurroundingText", "(suu)", wrong_target, len(wrong_target), 0)
    assert key("J")
    assert wait(0.5) is None
    send("SetSurroundingText", "(suu)", armor, len(armor), 0)

    # A previous context's result must not appear even if focus comes back.
    assert key("J")
    send("FocusOut")
    send("FocusIn")
    assert wait(0.5) is None
    assert key("J")
    send("SetSurroundingTextPosition", "(uu)", 0, 0)
    assert wait(0.5) is None
    assert key("J")  # no selection and no accessibility fallback
    assert wait(0.5) is None

    send("SetSurroundingText", "(suu)", armor, 0, len(armor))
    send("SetCapability", "(t)", 0)
    assert key("J")  # the old surrounding text is no longer valid
    assert wait(0.5) is None
    call("/controller", "org.fcitx.Fcitx.Controller1", "Exit")


def main() -> None:
    if len(sys.argv) != 2 or not os.path.isabs(sys.argv[1]):
        raise SystemExit("usage: smoke.py /absolute/path/to/sealtext")
    cli = sys.argv[1]
    with tempfile.TemporaryDirectory() as home:
        os.environ.update(
            HOME=home, XDG_CONFIG_HOME=home, FCITX_CONFIG_HOME=f"{home}/fcitx5",
            XDG_RUNTIME_DIR=home, GNUPGHOME=home,
        )
        for name in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
            os.environ.pop(name, None)
        for name in ("issuer", "recipient"):
            subprocess.run(
                ["gpg", "--batch", "--passphrase", "", "--quick-generate-key",
                 f"Desktop test <{name}@sealtext.invalid>", "future-default", "default", "0"],
                check=True,
            )
        listing = subprocess.check_output(["gpg", "--with-colons", "--list-secret-keys"], text=True)
        lines = listing.splitlines()
        primaries = [lines[i + 1].split(":")[9] for i, line in enumerate(lines) if line.startswith("sec:")]
        assert len(primaries) == 2
        config = Path(home, "fcitx5/conf/sealtext.conf")
        config.parent.mkdir(parents=True)
        config.write_text(
            f"SealtextPath={cli}\nSigner={primaries[0]}\nTarget=desktop:test\n"
            f"Recipients={','.join(primaries)}\n"
            "RevealKey=Control+Alt+Shift+R\nCopyKey=Control+Alt+Shift+C\n"
            "SealKey=Control+Alt+Shift+S\nCommitKey=Control+Alt+Shift+J\n"
        )
        session = Gio.TestDBus.new(Gio.TestDBusFlags.NONE)
        session.up()
        try:
            with subprocess.Popen([
                "fcitx5", "-D", "--disable=all", "--enable=keyboard,dbus,dbusfrontend,sealtext"
            ]) as server:
                try:
                    flags = Gio.DBusConnectionFlags
                    bus = Gio.DBusConnection.new_for_address_sync(
                        session.get_bus_address(),
                        flags.AUTHENTICATION_CLIENT | flags.MESSAGE_BUS_CONNECTION,
                    )
                    exercise(bus, cli, primaries)
                    assert server.wait(timeout=3) == 0
                finally:
                    server.terminate()
        finally:
            session.down()
    print("Fcitx5 selection and commit smoke test passed")


if __name__ == "__main__":
    main()
