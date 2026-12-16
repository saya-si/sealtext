#!/usr/bin/python3 -I
"""Manage an isolated XFCE test install. Never edit input or GnuPG defaults."""
import argparse
import hashlib
import json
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
LAUNCHERS = (
    "sealtext", "sealtext-compose", "sealtext-actions", "sealtext-selection-witness",
    "sealtext-dispatch", "sealtext-xfce", "sealtext-mediator",
)
BUNDLE = Path(__file__).resolve().parents[1]
LAUNCHER_HASHES = ROOT / ".launcher-sha256.json"
BASELINE = ROOT / ".custody.json"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def custody():
    """Compare secret presence and configuration, never secret key bytes."""
    home = Path(os.environ.get("GNUPGHOME") or Path.home() / ".gnupg")
    if not home.is_absolute():
        sys.exit("GNUPGHOME must be absolute")
    records = []
    config = []
    if home.exists():
        listing = subprocess.check_output([
            "/usr/bin/gpg", "--no-options", "--batch", "--no-auto-check-trustdb",
            "--with-colons", "--with-keygrip", "--with-subkey-fingerprint",
            "--list-secret-keys",
        ], timeout=30)
        for line in listing.splitlines():
            fields = line.split(b":")
            if fields[0] in (b"sec", b"ssb"):
                records.append((fields[0], fields[4], fields[14]))
            elif fields[0] in (b"fpr", b"grp"):
                records.append((fields[0], fields[9]))
        # Exclude mutable GnuPG databases and agent state. Include nested
        # configuration, file modes, symlink targets and private file metadata.
        for directory, dirs, files in os.walk(home, onerror=raise_error, followlinks=False):
            for name in sorted(dirs + files):
                path = Path(directory) / name
                rel = path.relative_to(home)
                info = path.lstat()
                if rel.parts[0] in ("private-keys-v1.d", "openpgp-revocs.d", "secring.gpg"):
                    records.append((os.fsencode(rel), str((info.st_mode, info.st_size,
                                                           info.st_mtime_ns)).encode()))
                elif path.is_symlink():
                    config.append((str(rel), info.st_mode, os.readlink(path)))
                elif path.is_file() and (
                    name.endswith((".conf", ".cfg")) or rel.parts[0] == "conf.d"
                    or name in ("options", "sshcontrol", "trustlist.txt", "gpg.conf-2")
                ):
                    config.append((str(rel), info.st_mode, digest(path.read_bytes())))
    return {
        "home": digest(os.fsencode(home)),
        "secret_inventory": digest(repr(sorted(records)).encode()),
        "config_tree": digest(json.dumps(sorted(config)).encode()),
    }


def raise_error(error):
    raise error


def wheel_path():
    manifest = json.loads((BUNDLE / "manifest.json").read_text())
    wheels = list(BUNDLE.glob("*.whl"))
    if (len(wheels) != 1 or wheels[0].name != manifest["wheel"]
            or wheels[0].is_symlink() or digest(wheels[0].read_bytes()) != manifest["wheel_sha256"]):
        sys.exit("Bundled wheel failed SHA-256 verification")
    return wheels[0]


def launcher_hashes():
    # Pip writes the absolute venv interpreter into each generated script.
    hashes = {}
    for name in LAUNCHERS:
        path = BIN / name
        if path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK):
            sys.exit("Missing or invalid launcher " + name)
        hashes[name] = digest(path.read_bytes())
    return hashes


def verify():
    wheel = wheel_path()
    if LAUNCHER_HASHES.is_symlink() or not LAUNCHER_HASHES.is_file():
        sys.exit("Missing launcher hash baseline")
    if json.loads(LAUNCHER_HASHES.read_text()) != launcher_hashes():
        sys.exit("Installed console launcher differs from installation")
    if not ENTRY.is_file() or ENTRY.read_text() != desktop():
        sys.exit("Desktop entry missing or modified")
    subprocess.run([BIN / "python", "-I", "-c", """
from pathlib import Path
import sys
import zipfile
from importlib.util import find_spec
root = Path(sys.argv[1])
package = Path(find_spec("sealtext").origin).resolve()
if sys.prefix != str(root) or not package.is_relative_to(root):
    sys.exit("Unexpected Sealtext installation")
with zipfile.ZipFile(sys.argv[2]) as wheel:
    for name in wheel.namelist():
        if name.startswith("sealtext/") and not name.endswith("/"):
            if (package.parents[1] / name).read_bytes() != wheel.read(name):
                sys.exit("Installed module differs from wheel")
import sealtext.shield
import sealtext.ciphertext_actions
import pyatspi
""", ROOT, wheel], check=True)
    print("Verified local wheel, venv, desktop libraries and launchers")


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
    wheel = wheel_path()
    ROOT.mkdir(mode=0o700, parents=True)
    created = False
    try:
        OWNER.write_text(COMMAND)
        subprocess.run(["/usr/bin/python3", "-I", "-m", "venv", "--system-site-packages", ROOT],
                       check=True)
        subprocess.run([BIN / "python", "-I", "-m", "pip", "--isolated", "install",
                        "--no-index", "--no-deps", "--no-cache-dir", "--ignore-installed", wheel],
                       env=dict(os.environ, PIP_CONFIG_FILE=os.devnull), check=True)
        LAUNCHER_HASHES.write_text(json.dumps(launcher_hashes(), sort_keys=True))
        ENTRY.parent.mkdir(parents=True, exist_ok=True)
        with ENTRY.open("x") as stream:
            created = True
            stream.write(desktop())
        verify()
    except BaseException:
        if created:
            ENTRY.unlink(missing_ok=True)
        shutil.rmtree(ROOT)
        raise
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
    parser.add_argument("action", choices=("install", "verify", "enable", "disable", "uninstall", "doctor"))
    action = parser.parse_args().action
    if action not in ("install", "doctor"):
        if ROOT.is_symlink() or not OWNER.is_file() or OWNER.read_text() != COMMAND:
            sys.exit("No managed Sealtext test installation")
    if action in ("enable", "doctor"):
        return {"enable": enable, "doctor": doctor}[action]()
    before = custody()
    if action == "verify" and json.loads(BASELINE.read_text()) != before:
        sys.exit("GnuPG home, secret inventory or configuration changed since installation")
    try:
        if action == "install":
            install()
            BASELINE.write_text(json.dumps(before))
        elif action == "verify":
            verify()
        elif action == "disable":
            disable()
        else:
            disable()
            if ENTRY.is_file() and ENTRY.read_text() == desktop():
                ENTRY.unlink()
            shutil.rmtree(ROOT)
    finally:
        if custody() != before:
            sys.exit("GnuPG home, secret inventory or configuration changed during " + action)
    print("GnuPG secret inventory and configuration digests unchanged")


if __name__ == "__main__":
    main()
