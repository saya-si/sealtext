from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from sealtext import composer
from sealtext.keyring import Identity, KeyringError, list_identities

HAS_QT = find_spec("PySide6") is not None
if HAS_QT:
    from PySide6.QtCore import QEvent, Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication
    from sealtext.shield import Composer

BODY = "private-test-value 🌐\n雪 and cafe\u0301\n"
TARGET = "project:private-purpose"
CHOICES = (Identity("A" * 40, "Same label"), Identity("B" * 40, "Same label"))


@unittest.skipUnless(HAS_QT, "install the composer extra to run Qt tests")
class ComposerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(os.environ, QT_QPA_PLATFORM="offscreen"):
            cls.app = QApplication.instance() or QApplication(["composer-test"])
        if cls.app.platformName() != "offscreen":
            raise unittest.SkipTest("never exercise the desktop clipboard")

    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        env = patch.dict(os.environ, GNUPGHOME=self.home.name, SEALTEXT_GPG="gpg")
        env.start()
        self.addCleanup(env.stop)
        self.clipboard = self.app.clipboard()
        self.clipboard.setText("unchanged")
        self.addCleanup(self.clipboard.clear)

    def prepare(self, dialog):
        dialog.show()
        self.app.processEvents()
        self.assertTrue(dialog.body.hasFocus())
        self.assertFalse(dialog.submit.isEnabled())
        dialog.body.setText(BODY)
        dialog.mask.click()
        dialog.kind.setText("note")
        dialog.target.setText(TARGET)
        dialog.recipients.item(0).setSelected(True)
        self.assertFalse(dialog.submit.isEnabled())  # No implicit signer among several.
        dialog.signer.setCurrentIndex(1)
        self.assertTrue(dialog.submit.isEnabled())

    def wait(self, dialog):
        for _ in range(500):
            if dialog.process is None:
                return
            QTest.qWait(10)
        dialog.reject()
        self.fail("composer did not finish")

    def test_cancel_focus_loss_and_window_close(self):
        for action in ("cancel", "escape", "deactivate", "close"):
            with self.subTest(action=action):
                dialog = Composer(CHOICES, CHOICES)
                self.prepare(dialog)
                if action == "cancel":
                    dialog.cancel.click()
                elif action == "escape":
                    QTest.keyClick(dialog.body, Qt.Key_Escape)
                elif action == "deactivate":
                    self.app.sendEvent(dialog, QEvent(QEvent.WindowDeactivate))
                else:
                    dialog.close()
                self.assertEqual(dialog.exit_code, 1)
                self.assertFalse(dialog.isVisible())
                self.assertEqual(dialog.body.text(), "")
                self.assertEqual(dialog.ciphertext, b"")
                self.assertEqual(self.clipboard.text(), "unchanged")

    def test_failure_discard_and_cancellation_during_seal(self):
        # Even a child that echoes the entire private pipe must never publish it.
        child = Path(self.home.name) / "fake"
        for case in ("echo", "nonzero", "cancel", "timeout"):
            with self.subTest(case=case):
                command = "tee /dev/stderr" if case == "echo" else "cat; exit 4"
                if case in ("cancel", "timeout"):
                    command = "exec sleep 10"
                child.write_text("#!/bin/sh\n" + command + "\n")
                child.chmod(0o700)
                dialog = Composer(CHOICES, CHOICES, copy=True)
                self.prepare(dialog)
                with patch.object(sys, "executable", str(child)):
                    dialog.submit.click()
                    if case == "timeout":
                        dialog.timer.start(1)
                    if case == "cancel":
                        dialog.cancel.click()
                    self.wait(dialog)
                self.assertEqual(dialog.exit_code, 1 if case == "cancel" else 3)
                self.assertEqual(dialog.ciphertext, b"")
                self.assertEqual(dialog.body.text(), "")
                self.assertEqual(self.clipboard.text(), "unchanged")

    def test_unavailable_keyring(self):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(composer, "list_identities", side_effect=KeyringError(BODY)):
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(composer.main([]), 3)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn(BODY, err.getvalue())

    def test_external_focus_cancels_pending_cli_without_responding_to_target(self):
        from PySide6.QtWidgets import QLineEdit

        target = QLineEdit()
        self.addCleanup(target.close)
        target.show()
        self.app.processEvents()
        dialog = Composer(CHOICES, CHOICES)
        self.prepare(dialog)
        QTest.keyClicks(self.app.focusWidget(), "shielded")
        self.assertIn("shielded", dialog.body.text())
        dialog.submit.click()
        self.app.sendEvent(dialog, QEvent(QEvent.WindowDeactivate))
        self.app.processEvents()
        self.assertEqual(target.text(), "")
        self.assertEqual(dialog.ciphertext, b"")
        self.assertEqual(dialog.exit_code, 1)
        self.assertIsNone(dialog.process)
        self.assertEqual(self.clipboard.text(), "unchanged")

    @unittest.skipUnless(shutil.which("gpg"), "requires GnuPG")
    def test_real_cli_stdout_and_explicit_copy(self):
        for user in ("A", "B"):
            subprocess.run(
                ["gpg", "--no-options", "--batch", "--pinentry-mode", "loopback", "--passphrase",
                 "", "--quick-generate-key", f"Test {user} <{user}@example.invalid>",
                 "future-default", "default", "0"],
                capture_output=True, check=True,
            )
        recipients, signers = list_identities()
        private_tmp = Path(self.home.name) / "temp"
        private_tmp.mkdir()
        os.environ["TMPDIR"] = str(private_tmp)

        def interact(dialog):
            self.prepare(dialog)
            dialog.recipients.item(1).setSelected(True)
            dialog.submit.click()
            args = dialog.process.arguments()
            self.assertEqual(args, [
                "-P", "-m", "sealtext", "seal", "--context-stdin",
                "--signer", signers[1].fingerprint,
                "--recipient", recipients[0].fingerprint, "--recipient", recipients[1].fingerprint,
            ])
            self.assertEqual(dialog.body.text(), "")
            self.wait(dialog)
            self.assertEqual(dialog.exit_code, 0)
            dialog.close()

        for copy in (False, True):
            with self.subTest(copy=copy):
                stdout, stderr = io.TextIOWrapper(io.BytesIO()), io.StringIO()
                with patch.object(Composer, "exec", interact), redirect_stdout(stdout), redirect_stderr(stderr):
                    self.assertEqual(composer.main(["--copy" if copy else "--stdout"]), 0)
                data = stdout.buffer.getvalue()
                if copy:
                    self.assertEqual(data, b"")
                    data = self.clipboard.text().encode("ascii")
                else:
                    self.assertEqual(self.clipboard.text(), "unchanged")
                self.assertTrue(data.startswith(b"-----BEGIN PGP MESSAGE-----\n"))
                self.assertNotIn(BODY.encode(), data)
                self.assertEqual(stderr.getvalue(), "")
                self.assertEqual(list(private_tmp.iterdir()), [])
                opened = subprocess.run(
                    [sys.executable, "-m", "sealtext", "open", "--stdout", "--expect-kind", "note",
                     "--expect-issuer", signers[1].fingerprint],
                    input=data, capture_output=True, check=True,
                )
                self.assertEqual(opened.stdout, BODY.encode())
                metadata = json.loads(subprocess.check_output(
                    [sys.executable, "-m", "sealtext", "inspect"], input=data,
                ))
                self.assertEqual(metadata["headers"]["target"], TARGET)
                self.assertEqual(metadata["headers"]["recipient-fingerprints"],
                                 ",".join(sorted(r.fingerprint for r in recipients)))
