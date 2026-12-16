from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sealtext import clipboard_reader


class ClipboardReaderTests(unittest.TestCase):
    def executable(self, root: str, name: str) -> str:
        path = Path(root) / name
        path.write_text("#!/bin/sh\nexit 0\n")
        path.chmod(0o700)
        return str(path)

    def test_prefers_wayland_and_requests_text_exactly_once(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            wl = self.executable(root, "wl-paste")
            xc = self.executable(root, "xclip")
            self.assertEqual(
                clipboard_reader.clipboard_command(
                    wayland_display="wayland-1",
                    x_display=":1",
                    wl_paste=wl,
                    xclip=xc,
                ),
                (wl, "--type", "text/plain;charset=utf-8", "--no-newline"),
            )

    def test_x11_fallback_and_no_display_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            xc = self.executable(root, "xclip")
            self.assertEqual(
                clipboard_reader.clipboard_command(
                    wayland_display=None,
                    x_display=":0",
                    wl_paste=None,
                    xclip=xc,
                ),
                (xc, "-selection", "clipboard", "-out"),
            )
            self.assertIsNone(
                clipboard_reader.clipboard_command(
                    wayland_display=None,
                    x_display=None,
                    wl_paste=None,
                    xclip=xc,
                )
            )

    def test_main_emits_one_bounded_read_without_history(self) -> None:
        with (
            patch.object(clipboard_reader, "disable_core_dumps"),
            patch.object(
                clipboard_reader,
                "clipboard_command",
                return_value=("/reader", "--one-shot"),
            ),
            patch.object(
                clipboard_reader,
                "read_selection",
                return_value="private λ".encode(),
            ) as read,
            patch.object(os, "write", return_value=len("private λ".encode())) as write,
        ):
            self.assertEqual(clipboard_reader.main([]), 0)
        read.assert_called_once_with("/reader", "--one-shot", timeout=0.75)
        write.assert_called_once_with(1, "private λ".encode())

    def test_empty_or_unavailable_clipboard_releases_nothing(self) -> None:
        with patch.object(clipboard_reader, "disable_core_dumps"), patch.object(
            clipboard_reader, "clipboard_command", return_value=None
        ), patch.object(os, "write") as write:
            self.assertEqual(clipboard_reader.main([]), 1)
            write.assert_not_called()
