#!/usr/bin/python3 -I
"""Manage an isolated XFCE test install. Never edit input or GnuPG defaults."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path.home() / ".local/opt/sealtext-test"
BIN = ROOT / "bin"
COMMAND = str(BIN / "sealtext-xfce")
DATA = Path(os.getenv("XDG_DATA_HOME") or Path.home() / ".local/share")
ENTRY = DATA / "applications/si.saya.SealtextTest.desktop"
CHANNEL = ["xfconf-query", "-c", "xfce4-keyboard-shortcuts"]
PROPERTY = "/commands/custom/<Primary>e"
OWNER = ROOT / ".sealtext-test"
MARKER = ROOT / "shortcut"
LAUNCHERS = {
    "sealtext": "cli",
    "sealtext-compose": "composer",
    "sealtext-actions": "actions",
    "sealtext-selection-witness": "selection_witness",
    "sealtext-dispatch": "selection_dispatcher",
    "sealtext-xfce": "xfce",
}


def desktop():
    return f"""[Desktop Entry]
Type=Application
Name=Sealtext Test
Exec={COMMAND}
Icon=dialog-password
Categories=Utility;Security;
Actions=Copied;Compose;

[Desktop Action Copied]
Name=Check copied ciphertext
Exec={COMMAND} copied

[Desktop Action Compose]
Name=Shielded Compose
Exec={COMMAND} compose
"""


def install():
    if not DATA.is_absolute() or not re.fullmatch(r"/[a-zA-Z0-9_./+-]+", COMMAND):
        sys.exit("Use an absolute data directory and a simple home path without spaces")
    if os.path.lexists(ENTRY):
        sys.exit("Desktop entry already exists")
    source = Path(__file__).resolve().parents[1] / "src/sealtext"
    ROOT.mkdir(mode=0o700, parents=True)
    OWNER.write_text(COMMAND)
    BIN.mkdir()
    package = ROOT / "sealtext"
    package.mkdir()
    for module in source.glob("*.py"):
        shutil.copyfile(module, package / module.name)
    for name, module in LAUNCHERS.items():
        path = BIN / name
        path.write_text(f"""#!/bin/sh
export PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH='{ROOT}'
exec /usr/bin/python3 -P -c 'from sealtext.{module} import main; raise SystemExit(main())' "$@"
""")
        path.chmod(0o700)
    ENTRY.parent.mkdir(parents=True, exist_ok=True)
    with ENTRY.open("x") as stream:
        stream.write(desktop())
    print(COMMAND)


def query(*args):
    return subprocess.check_output([*CHANNEL, *args], text=True, timeout=5).removesuffix("\n")


def conflicts(properties):
    for prop in properties.splitlines():
        # Include window manager shortcuts, defaults and GTK modifier aliases.
        if re.search(r"/<(primary|control|ctrl|ctl)>e$", prop, re.I):
            yield prop


def enable():
    if not Path(COMMAND).is_file():
        sys.exit("Install first")
    properties = query("-l")
    if MARKER.exists() and PROPERTY in properties.splitlines() and query("-p", PROPERTY) == COMMAND:
        return
    if list(conflicts(properties)):
        sys.exit("Ctrl+E is occupied. No shortcut changed.")
    if query("-p", "/commands/custom/override") != "true":
        sys.exit("Custom shortcuts inactive. Configure in XFCE Keyboard settings.")
    query("-p", PROPERTY, "-n", "-t", "string", "-s", COMMAND)
    MARKER.write_text(COMMAND)


def disable():
    if MARKER.exists():
        if PROPERTY in query("-l").splitlines() and query("-p", PROPERTY) == COMMAND:
            query("-p", PROPERTY, "-r")
        MARKER.unlink()


def doctor():
    env = os.environ
    for name in ("XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE", "GTK_IM_MODULE", "QT_IM_MODULE"):
        print(name, env.get(name, "unset"))
    print("X display:", bool(env.get("DISPLAY")), "Wayland:", bool(env.get("WAYLAND_DISPLAY")))
    processes = set(subprocess.check_output(["ps", "-u", str(os.getuid()), "-o", "comm="],
                                            text=True).splitlines())
    print("Xwayland observed:", "Xwayland" in processes)
    print("XFCE settings daemon:", "xfsettingsd" in processes)
    print("GTK Fcitx modules:", [str(p) for p in Path("/usr/lib").glob("*/gtk-*/**/*fcitx*.so")])
    print("Fcitx running:", "fcitx5" in processes)
    managers = processes & {"xfce4-clipman", "clipit", "copyq", "parcellite", "klipper", "diodon"}
    print("Clipboard managers:", sorted(managers) or "unknown")
    try:
        print("XFCE Ctrl+E properties:", list(conflicts(query("-l"))))
    except (OSError, subprocess.SubprocessError):
        print("XFCE shortcuts unavailable")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("install", "enable", "disable", "uninstall", "doctor"))
    action = parser.parse_args().action
    if action not in ("install", "doctor"):
        if ROOT.is_symlink() or not OWNER.is_file() or OWNER.read_text() != COMMAND:
            sys.exit("No managed Sealtext test installation")
    if action == "uninstall":
        disable()
        if ENTRY.is_file() and ENTRY.read_text() == desktop():
            ENTRY.unlink()
        shutil.rmtree(ROOT)
    else:
        {"install": install, "doctor": doctor, "enable": enable, "disable": disable}[action]()


if __name__ == "__main__":
    main()
