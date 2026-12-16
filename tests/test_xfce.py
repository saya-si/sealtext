import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from sealtext import xfce
from sealtext.core import SealtextError


class XfceTests(unittest.TestCase):
    def test_secret_and_mixed_packets_never_reach_gpg(self):
        with tempfile.TemporaryDirectory() as home, patch.object(xfce.subprocess, "run") as run:
            source = Path(home) / "key"
            for data in (b"\xc5\x00", b"\xc6\x00\xc7\x00", b"\xc6\x00\xc8\x00",
                         b"\xc6\x00\xc6\x00", b"\xc6\xff"):
                source.write_bytes(data)
                with self.assertRaises(SealtextError):
                    xfce.import_public(source, ["A" * 40])
            run.assert_not_called()

    def test_copied_plaintext_does_not_open_any_surface(self):
        with (
            patch.object(xfce, "disable_core_dumps"),
            patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}),
            patch.object(xfce.selection_dispatcher, "read_selection", return_value=b"ordinary") as read,
            patch.object(xfce.selection_dispatcher, "_exec") as launch,
        ):
            self.assertEqual(xfce.main(["copied"]), 3)
            read.assert_called_once_with("/usr/bin/xclip", "-selection", "clipboard", "-out", timeout=2)
            launch.assert_not_called()

    def test_direct_signals_drain_sleeping_composer_group(self):
        for number in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(signal=number), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                composer = root / "composer"
                marker = root / "ready"
                # The leader only exits after reaping its sleeping child. Killing
                # just the leader cannot satisfy the process-group assertion.
                composer.write_text(
                    "#!/usr/bin/python3\n"
                    "import os, pathlib, signal, subprocess\n"
                    "signal.signal(signal.SIGTERM, lambda *_: None)\n"
                    "child = subprocess.Popen(['sleep', '30'])\n"
                    f"marker = pathlib.Path({str(marker)!r})\n"
                    "tmp = marker.with_suffix('.tmp')\n"
                    "tmp.write_text(str(os.getpid()))\n"
                    "tmp.rename(marker)\n"
                    "child.wait()\n"
                )
                composer.chmod(0o700)
                invocation = subprocess.Popen([
                    sys.executable, "-c",
                    "import asyncio, sys; from sealtext import xfce; "
                    "xfce.COMPOSER = sys.argv[1]; "
                    "sys.exit(asyncio.run(xfce.direct(sys.argv[2])))",
                    str(composer), str(root / "absent.sock"),
                ])
                group = None
                try:
                    deadline = time.monotonic() + 5
                    while not marker.exists() and invocation.poll() is None:
                        if time.monotonic() >= deadline:
                            self.fail("Composer did not start")
                        time.sleep(0.01)
                    self.assertTrue(marker.exists())
                    group = int(marker.read_text())
                    self.assertEqual(os.getpgid(group), group)
                    invocation.send_signal(number)
                    self.assertEqual(invocation.wait(timeout=5), 128 + number)
                    with self.assertRaises(ProcessLookupError):
                        os.killpg(group, 0)
                finally:
                    if invocation.poll() is None:
                        invocation.kill()
                        invocation.wait()
                    if group is not None:
                        try:
                            os.killpg(group, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
