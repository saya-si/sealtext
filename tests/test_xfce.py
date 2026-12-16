import os
from pathlib import Path
import tempfile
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

    def test_clipboard_routes_through_private_dispatcher(self):
        with (
            patch.object(xfce, "disable_core_dumps"),
            patch.object(xfce.selection_dispatcher, "main", return_value=7) as dispatch,
        ):
            self.assertEqual(xfce.main(["clipboard"]), 7)
        dispatch.assert_called_once_with([
            "--composer", xfce.COMPOSER,
            "--actions", xfce.ACTIONS,
            "--sealtext-cli", xfce.CLI,
            "--gpg", xfce.GPG,
            "--copy",
            "--selection-reader", str(xfce.BIN / "sealtext-clipboard-read"),
        ])
