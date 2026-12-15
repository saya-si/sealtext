"""Exercise disclosure dialogs offscreen, never touching the desktop clipboard."""

import subprocess
import sys
import unittest
from unittest.mock import patch

from PyQt6.QtCore import QTimer
from PyQt6.QtWidgets import QApplication, QMessageBox, QPlainTextEdit

import disclose


class DisclosureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication(["test", "-platform", "offscreen"])
        cls.app.setQuitOnLastWindowClosed(False)

    def setUp(self) -> None:
        self.enterContext(patch.object(disclose, "DIALOG_MS", 100))
        self.enterContext(patch.object(disclose, "COPY_MS", 100))
        self.clipboard = self.enterContext(patch.object(QApplication, "clipboard"))

    def test_bad_input_fails_without_echo(self) -> None:
        for body in (b"\xff", b"before\0after", b"a" * (disclose.MAX_BODY + 1)):
            result = subprocess.run(
                [sys.executable, disclose.__file__, "reveal"], input=body, capture_output=True
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout + result.stderr, b"")

    def test_reveal_is_plain_and_expires_without_copying(self) -> None:
        shown = []

        def inspect() -> None:
            view = self.app.activeModalWidget().findChild(QPlainTextEdit)
            shown.append(view.toPlainText())

        QTimer.singleShot(0, inspect)
        disclose.reveal("<b>plain text</b> — 測試")
        self.assertEqual(shown, ["<b>plain text</b> — 測試"])
        self.assertIsNone(self.app.activeModalWidget())
        self.clipboard.assert_not_called()

    def test_expired_confirmation_does_not_copy(self) -> None:
        disclose.copy("test")
        self.clipboard.assert_not_called()

    def confirm(self) -> None:
        prompt = self.app.activeModalWidget()
        for button in prompt.buttons():
            if prompt.buttonRole(button) == QMessageBox.ButtonRole.DestructiveRole:
                button.click()
                return

    def test_confirmed_copy_is_marked_and_cleared(self) -> None:
        clipboard = self.clipboard.return_value
        clipboard.ownsClipboard.return_value = True
        clipboard.mimeData.side_effect = lambda: clipboard.setMimeData.call_args.args[0]
        QTimer.singleShot(0, self.confirm)
        disclose.copy("test")
        data = clipboard.setMimeData.call_args.args[0]
        self.assertEqual(data.text(), "test")
        self.assertEqual(data.data("x-kde-passwordManagerHint"), b"secret")
        clipboard.clear.assert_called_once_with()

    def test_delayed_notification_for_our_copy_keeps_notice_open(self) -> None:
        clipboard = self.clipboard.return_value
        clipboard.ownsClipboard.return_value = True
        clipboard.mimeData.side_effect = lambda: clipboard.setMimeData.call_args.args[0]
        visible = []

        def notify() -> None:
            notice = self.app.activeModalWidget()
            callback = clipboard.dataChanged.connect.call_args.args[0]
            callback()
            visible.append(notice.isVisible())

        clipboard.dataChanged.connect.side_effect = lambda _: QTimer.singleShot(0, notify)
        QTimer.singleShot(0, self.confirm)
        disclose.copy("test")
        self.assertEqual(visible, [True])
        clipboard.clear.assert_called_once_with()

    def test_new_owner_is_undisturbed(self) -> None:
        clipboard = self.clipboard.return_value
        clipboard.ownsClipboard.side_effect = [True, False]
        QTimer.singleShot(0, self.confirm)
        disclose.copy("test")
        clipboard.setMimeData.assert_called_once()
        clipboard.mimeData.assert_not_called()
        clipboard.clear.assert_not_called()
