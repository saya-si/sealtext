#!/usr/bin/python3
"""Exercise the Fcitx return broker with real Fcitx D-Bus input contexts."""

from __future__ import annotations

import asyncio
import base64
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from gi.repository import Gio, GLib

from sealtext.fcitx_return import FcitxReturnSession

SERVICE = "org.fcitx.Fcitx5"
INPUT_METHOD = "org.fcitx.Fcitx.InputMethod1"
CONTEXT = "org.fcitx.Fcitx.InputContext1"
SURROUNDING = 1 << 6


def armor() -> bytes:
    packets = (
        b"\x84\x0b\x03"
        + bytes.fromhex("0123456789ABCDEF")
        + b"\x12\x00"
        + b"\xd2\x01\x01"
    )
    return (
        b"-----BEGIN PGP MESSAGE-----\n\n"
        + base64.b64encode(packets)
        + b"\n-----END PGP MESSAGE-----\n"
    )


class Context:
    def __init__(self, bus: Gio.DBusConnection, program: str) -> None:
        self.bus = bus
        self.commits: list[str] = []
        end = time.monotonic() + 5
        while True:
            try:
                self.path, _ = self.call(
                    "/org/freedesktop/portal/inputmethod",
                    INPUT_METHOD,
                    "CreateInputContext",
                    GLib.Variant("(a(ss))", ([("program", program)],)),
                )
                break
            except GLib.Error:
                if time.monotonic() >= end:
                    raise
                time.sleep(0.05)
        bus.signal_subscribe(
            SERVICE,
            CONTEXT,
            "CommitString",
            self.path,
            None,
            0,
            lambda *args: self.commits.append(args[5].unpack()[0]),
        )

    def call(self, path: str, interface: str, method: str, args=None):
        return self.bus.call_sync(
            SERVICE, path, interface, method, args, None, 0, 3000, None
        ).unpack()

    def send(self, method: str, signature: str = "()", *args):
        return self.call(self.path, CONTEXT, method, GLib.Variant(signature, args))

    def focus_in(self) -> None:
        self.send("FocusIn")

    def focus_out(self) -> None:
        self.send("FocusOut")

    def surrounding(self, text: str, cursor: int, anchor: int) -> None:
        self.send("SetSurroundingText", "(suu)", text, cursor, anchor)

    def reset(self) -> None:
        self.send("Reset")

    def key(self, letter: str) -> None:
        self.send("ProcessKeyEvent", "(uuubu)", ord(letter), 0, 0, False, 0)

    def wait_commit(self, timeout: float = 2.0) -> str | None:
        end = time.monotonic() + timeout
        while not self.commits and time.monotonic() < end:
            GLib.MainContext.default().iteration(False)
            time.sleep(0.01)
        return self.commits.pop(0) if self.commits else None


async def begin(path: str) -> FcitxReturnSession:
    session = await FcitxReturnSession.try_begin(path)
    assert session is not None
    return session


def exercise(bus: Gio.DBusConnection, socket_path: str) -> None:
    editor = Context(bus, "sealtext-smoke-editor")
    other = Context(bus, "sealtext-smoke-other")
    message = armor()

    editor.focus_in()
    editor.send("SetCapability", "(t)", SURROUNDING)
    editor.surrounding("before", 6, 6)

    # The connection capability survives the shield's expected focus cycle.
    session = asyncio.run(begin(socket_path))
    assert session.anchor.width >= 0 and session.anchor.height >= 0
    editor.focus_out()
    editor.focus_in()
    assert asyncio.run(session.commit(message))
    assert editor.wait_commit() == message.decode("ascii")

    # A client Reset immediately followed by the normal FocusOut is the
    # Qt/Fcitx departure handshake and remains eligible after exact revalidation.
    session = asyncio.run(begin(socket_path))
    editor.reset()
    editor.focus_out()
    editor.focus_in()
    assert asyncio.run(session.commit(message))
    assert editor.wait_commit() == message.decode("ascii")

    # Editing the retained target makes its surrounding-state witness stale.
    session = asyncio.run(begin(socket_path))
    editor.focus_out()
    editor.surrounding("changed", 7, 7)
    editor.focus_in()
    assert not asyncio.run(session.commit(message))
    assert editor.wait_commit(0.2) is None

    # Focusing another context invalidates the capability even if focus returns.
    editor.surrounding("before", 6, 6)
    session = asyncio.run(begin(socket_path))
    editor.focus_out()
    other.focus_in()
    other.focus_out()
    editor.focus_in()
    assert not asyncio.run(session.commit(message))
    assert editor.wait_commit(0.2) is None

    # A target key event also invalidates the pending transaction.
    session = asyncio.run(begin(socket_path))
    editor.key("x")
    editor.focus_out()
    editor.focus_in()
    assert not asyncio.run(session.commit(message))
    assert editor.wait_commit(0.2) is None

    editor.call("/controller", "org.fcitx.Fcitx.Controller1", "Exit")


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: smoke.py /absolute/fcitx-prefix")
    prefix = Path(sys.argv[1]).resolve()
    if not prefix.is_dir():
        raise SystemExit("Fcitx prefix does not exist")
    addon_candidates = tuple(prefix.rglob("libsealtextreturn.so"))
    if len(addon_candidates) != 1:
        raise SystemExit("expected exactly one installed Sealtext return addon")
    system_addons = tuple(
        path
        for path in (
            Path("/usr/lib64/fcitx5"),
            Path("/usr/lib/x86_64-linux-gnu/fcitx5"),
            Path("/usr/lib/fcitx5"),
        )
        if path.is_dir()
    )
    addon_dirs = (addon_candidates[0].parent, *system_addons)
    data_dirs = tuple(
        path
        for path in (prefix / "share/fcitx5", Path("/usr/share/fcitx5"))
        if path.is_dir()
    )
    with tempfile.TemporaryDirectory() as home:
        os.environ.update(
            HOME=home,
            XDG_CONFIG_HOME=home,
            FCITX_CONFIG_HOME=f"{home}/fcitx5",
            XDG_RUNTIME_DIR=home,
            FCITX_ADDON_DIRS=":".join(map(str, addon_dirs)),
            FCITX_DATA_DIRS=":".join(map(str, data_dirs)),
            SEALTEXT_FCITX_RETURN_SOCKET=f"{home}/fcitx-return.sock",
        )
        for name in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
            os.environ.pop(name, None)
        session = Gio.TestDBus.new(Gio.TestDBusFlags.NONE)
        session.up()
        try:
            with subprocess.Popen(
                [
                    "fcitx5",
                    "-D",
                    "--disable=all",
                    "--enable=keyboard,dbus,dbusfrontend,sealtextreturn",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as server:
                try:
                    flags = Gio.DBusConnectionFlags
                    bus = Gio.DBusConnection.new_for_address_sync(
                        session.get_bus_address(),
                        flags.AUTHENTICATION_CLIENT | flags.MESSAGE_BUS_CONNECTION,
                    )
                    socket_path = os.environ["SEALTEXT_FCITX_RETURN_SOCKET"]
                    deadline = time.monotonic() + 5
                    while not Path(socket_path).is_socket():
                        if time.monotonic() >= deadline:
                            raise TimeoutError("Fcitx return socket did not appear")
                        time.sleep(0.05)
                    exercise(bus, socket_path)
                    assert server.wait(timeout=3) == 0
                finally:
                    server.terminate()
        finally:
            session.down()
    print("Fcitx return broker smoke test passed")


if __name__ == "__main__":
    main()
