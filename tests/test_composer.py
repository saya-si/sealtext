from __future__ import annotations

import base64
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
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
    import sealtext.shield as shield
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

    def fake_worker(self, name: str, source: str) -> Path:
        path = Path(self.home.name) / name
        path.write_text(
            "import os\nos.setsid()\n" + source,
            encoding="utf-8",
        )
        return path

    def worker_patch(self, path: Path):
        return patch.object(
            shield,
            "_worker_command",
            return_value=(sys.executable, [str(path)]),
        )

    def compose(self, dialog):
        dialog.show()
        self.app.processEvents()
        self.assertEqual(dialog.stage, "compose")
        self.assertTrue(dialog.compose_panel.isVisible())
        self.assertFalse(dialog.address_panel.isVisible())
        self.assertTrue(dialog.body.hasFocus())
        self.assertFalse(dialog.primary.isVisible())
        self.assertFalse(dialog.cancel.isVisible())
        dialog.body.setText(BODY)

    def prepare(self, dialog):
        self.compose(dialog)
        QTest.keyClick(dialog.body, Qt.Key_Return, Qt.ControlModifier)
        self.app.processEvents()
        self.assertEqual(dialog.stage, "address")
        self.assertFalse(dialog.compose_panel.isVisible())
        self.assertTrue(dialog.address_panel.isVisible())
        self.assertEqual(dialog.body.text(), BODY)
        self.assertNotIn("private-test-value", dialog.draft_summary.text())
        dialog.kind.setText("note")
        dialog.target.setText(TARGET)
        dialog.recipients.item(0).setSelected(True)
        self.assertFalse(dialog.primary.isEnabled())  # No implicit signer among several.
        dialog.signer.setCurrentIndex(1)
        self.assertTrue(dialog.primary.isEnabled())

    def wait(self, dialog):
        for _ in range(500):
            if dialog.process is None:
                return
            QTest.qWait(10)
        dialog.reject()
        self.fail("composer did not finish")

    def test_cancel_escape_and_window_close(self):
        for action in ("cancel", "escape", "close"):
            with self.subTest(action=action):
                dialog = Composer(CHOICES, CHOICES)
                self.prepare(dialog)
                if action == "cancel":
                    dialog.cancel.click()
                elif action == "escape":
                    QTest.keyClick(dialog, Qt.Key_Escape)
                else:
                    dialog.close()
                self.assertEqual(dialog.exit_code, 1)
                self.assertFalse(dialog.isVisible())
                self.assertEqual(dialog.body.text(), "")
                self.assertEqual(dialog.ciphertext, b"")
                self.assertEqual(self.clipboard.text(), "unchanged")

    def test_default_focus_loss_masks_and_resumes(self):
        dialog = Composer(CHOICES, CHOICES)
        self.compose(dialog)
        dialog.mask.setChecked(False)
        self.assertFalse(dialog.body.is_masked())
        original = dialog.body.text()
        with patch.object(QApplication, "activeWindow", return_value=None):
            self.app.sendEvent(dialog, QEvent(QEvent.WindowDeactivate))
            self.app.processEvents()
        self.assertTrue(dialog.isVisible())
        self.assertEqual(dialog.exit_code, 1)
        self.assertTrue(dialog.body.is_masked())
        self.assertEqual(dialog.body.text(), original)
        self.assertIn("Paused", dialog.status.text())
        self.app.sendEvent(dialog, QEvent(QEvent.WindowActivate))
        self.app.processEvents()
        self.assertFalse(dialog.body.is_masked())
        self.assertEqual(dialog.body.text(), original)
        dialog.reject()

    def test_cancel_focus_policy_remains_available_to_context_adapter(self):
        dialog = Composer(CHOICES, CHOICES, focus_loss_policy="cancel")
        self.prepare(dialog)
        with patch.object(QApplication, "activeWindow", return_value=None):
            self.app.sendEvent(dialog, QEvent(QEvent.WindowDeactivate))
            self.app.processEvents()
        self.assertFalse(dialog.isVisible())
        self.assertEqual(dialog.body.text(), "")
        self.assertEqual(dialog.ciphertext, b"")

    def test_failure_discard_and_cancellation_during_seal(self):
        # Even a child that echoes the entire private pipe must never publish it.
        for case in ("echo", "nonzero", "cancel", "timeout"):
            with self.subTest(case=case):
                if case == "echo":
                    source = (
                        "import sys\n"
                        "data=sys.stdin.buffer.read()\n"
                        "sys.stderr.buffer.write(data)\n"
                    )
                elif case == "nonzero":
                    source = "import sys\nsys.stdin.buffer.read()\nraise SystemExit(4)\n"
                else:
                    source = "import time\ntime.sleep(10)\n"
                child = self.fake_worker(f"fake-{case}.py", source)
                dialog = Composer(CHOICES, CHOICES, copy=True)
                self.prepare(dialog)
                with self.worker_patch(child):
                    dialog.primary.click()
                    if case == "timeout":
                        dialog.timer.start(1)
                    if case == "cancel":
                        dialog.cancel.click()
                    self.wait(dialog)
                self.assertEqual(dialog.exit_code, 1 if case == "cancel" else 3)
                self.assertEqual(dialog.ciphertext, b"")
                self.assertEqual(dialog.body.text(), "")
                self.assertEqual(self.clipboard.text(), "unchanged")

    def test_direct_constructor_rejects_unknown_recipient_preset(self):
        with self.assertRaises(ValueError):
            Composer(
                CHOICES,
                (CHOICES[0],),
                preselected_recipients=("C" * 40,),
            )

    def test_recipient_preset_is_hidden_during_capture_and_visible_for_review(self):
        dialog = Composer(
            CHOICES,
            (CHOICES[0],),
            preselected_recipients=(CHOICES[1].fingerprint,),
        )
        self.compose(dialog)
        self.assertFalse(dialog.recipients.isVisible())
        self.assertEqual(dialog.recipients.selectedItems(), [])
        QTest.keyClick(dialog.body, Qt.Key_Return, Qt.ControlModifier)
        self.app.processEvents()
        self.assertEqual(dialog.stage, "address")
        self.assertTrue(dialog.recipients.isVisible())
        self.assertEqual(
            [item.data(Qt.ItemDataRole.UserRole) for item in dialog.recipients.selectedItems()],
            [CHOICES[1].fingerprint],
        )
        self.assertEqual(dialog.count.text(), "Recipients · 1 selected")
        self.assertTrue(dialog.primary.isEnabled())
        dialog.reject()

    def test_capture_is_minimal_then_addressing_replaces_it(self):
        dialog = Composer(CHOICES, CHOICES)
        self.compose(dialog)
        initial = dialog.height()
        self.assertFalse(dialog.recipients.isVisible())
        self.assertFalse(dialog.signer.isVisible())
        self.assertFalse(dialog.kind.isVisible())
        self.assertFalse(dialog.target.isVisible())
        self.assertFalse(dialog.status.isVisible())
        self.assertFalse(dialog.cancel.isVisible())
        self.assertFalse(dialog.primary.isVisible())

        QTest.keyClick(dialog.body, Qt.Key_Return, Qt.ControlModifier)
        self.app.processEvents()
        self.assertEqual(dialog.stage, "address")
        self.assertFalse(dialog.body.isVisible())
        self.assertTrue(dialog.recipients.isVisible())
        self.assertTrue(dialog.signer.isVisible())
        self.assertGreater(dialog.height(), initial)
        self.assertIn(str(len(BODY)), dialog.draft_summary.text())
        self.assertNotIn(BODY.splitlines()[0], dialog.draft_summary.text())

        dialog.edit_button.click()
        self.app.processEvents()
        self.assertEqual(dialog.stage, "compose")
        self.assertTrue(dialog.body.isVisible())
        self.assertEqual(dialog.body.text(), BODY)
        dialog.reject()

    def test_enter_edits_ctrl_enter_advances_then_seals(self):
        dialog = Composer(CHOICES, CHOICES)
        self.compose(dialog)
        before = dialog.body.text()
        QTest.keyClick(dialog.body, Qt.Key_Return)
        self.assertEqual(dialog.body.text(), before + "\n")
        QTest.keyClick(dialog.body, Qt.Key_Return, Qt.ControlModifier)
        self.app.processEvents()
        self.assertEqual(dialog.stage, "address")

        dialog.recipients.item(0).setSelected(True)
        dialog.signer.setCurrentIndex(1)
        with patch.object(dialog, "_seal") as seal:
            QTest.keyClick(dialog, Qt.Key_Return, Qt.ControlModifier)
            seal.assert_called_once_with()
        dialog.reject()

    def test_success_terminates_lingering_descendants_before_acceptance(self):
        pidfile = Path(self.home.name) / "success-descendant.pid"
        packets = (
            b"\x84\x0b\x03"
            + bytes.fromhex("0123456789ABCDEF")
            + b"\x12\x00"
            + b"\xd2\x01\x01"
        )
        armor = (
            b"-----BEGIN PGP MESSAGE-----\n\n"
            + base64.b64encode(packets)
            + b"\n-----END PGP MESSAGE-----\n"
        )
        source = (
            "import pathlib,subprocess,sys\n"
            "child=subprocess.Popen([sys.executable,'-c',"
            "'import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(30)'],"
            "stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
            f"pathlib.Path({str(pidfile)!r}).write_text(str(child.pid))\n"
            "sys.stdin.buffer.read()\n"
            f"sys.stdout.buffer.write({armor!r})\n"
        )
        child = self.fake_worker("success-with-descendant.py", source)
        dialog = Composer(CHOICES, CHOICES)
        self.prepare(dialog)
        with self.worker_patch(child):
            dialog.primary.click()
            self.wait(dialog)
        self.assertEqual(dialog.exit_code, 0)
        self.assertEqual(dialog.ciphertext, armor)
        self.assertTrue(pidfile.exists())
        descendant = int(pidfile.read_text().strip())

        def running(pid: int) -> bool:
            try:
                state = Path(f"/proc/{pid}/stat").read_text().split()[2]
            except FileNotFoundError:
                return False
            return state not in {"Z", "X"}

        for _ in range(200):
            if not running(descendant):
                break
            QTest.qWait(10)
        self.assertFalse(running(descendant), "owned descendant survived successful transaction")

    def test_worker_command_is_independent_of_qt_unix_flags(self):
        program, arguments = shield._worker_command(["seal", "--context-stdin"])
        self.assertEqual(program, sys.executable)
        self.assertEqual(
            arguments,
            ["-P", "-m", "sealtext.worker", "seal", "--context-stdin"],
        )

    def test_ctrl_enter_in_metadata_fields_invokes_seal(self):
        class RecordingComposer(Composer):
            def __init__(self):
                self.seal_calls = 0
                super().__init__(CHOICES, CHOICES)

            def _seal(self):
                self.seal_calls += 1

        dialog = RecordingComposer()
        self.prepare(dialog)
        QTest.keyClick(dialog.kind, Qt.Key_Return, Qt.ControlModifier)
        QTest.keyClick(dialog.target, Qt.Key_Return, Qt.ControlModifier)
        self.assertEqual(dialog.seal_calls, 2)
        dialog.reject()

    def test_cancel_terminates_descendants_in_private_process_group(self):
        pidfile = Path(self.home.name) / "descendant.pid"
        source = (
            "import pathlib,subprocess,sys,time\n"
            "child=subprocess.Popen([sys.executable,'-c',"
            "'import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(30)'])\n"
            f"pathlib.Path({str(pidfile)!r}).write_text(str(child.pid))\n"
            "time.sleep(30)\n"
        )
        child = self.fake_worker("spawn-descendant.py", source)
        dialog = Composer(CHOICES, CHOICES)
        self.prepare(dialog)
        with self.worker_patch(child):
            dialog.primary.click()
            for _ in range(200):
                if pidfile.exists() and dialog._process_group is not None:
                    break
                QTest.qWait(10)
            self.assertTrue(pidfile.exists())
            self.assertIsNotNone(dialog._process_group)
            descendant = int(pidfile.read_text().strip())
            dialog.cancel.click()

        self.assertIsNone(dialog.process)
        self.assertIsNone(dialog._process_group)
        self.assertEqual(dialog.body.text(), "")

        def running(pid: int) -> bool:
            try:
                state = Path(f"/proc/{pid}/stat").read_text().split()[2]
            except FileNotFoundError:
                return False
            return state not in {"Z", "X"}

        for _ in range(200):
            if not running(descendant):
                break
            QTest.qWait(10)
        self.assertFalse(running(descendant), "owned descendant survived shield cancellation")

    def test_invalid_or_unavailable_recipient_preset_fails_before_ui(self):
        for value, expected in (("not-a-fingerprint", 2), ("C" * 40, 3)):
            with self.subTest(value=value):
                out, err = io.StringIO(), io.StringIO()
                with (
                    patch.object(composer, "disable_core_dumps"),
                    patch.object(composer, "list_identities", return_value=(CHOICES, (CHOICES[0],))),
                    redirect_stdout(out),
                    redirect_stderr(err),
                ):
                    self.assertEqual(composer.main(["--recipient", value]), expected)
                self.assertEqual(out.getvalue(), "")
                self.assertIn("recipient", err.getvalue())

    def test_unavailable_keyring(self):
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(composer, "disable_core_dumps") as harden,
            patch.object(composer, "list_identities", side_effect=KeyringError(BODY)),
        ):
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(composer.main([]), 3)
            harden.assert_called_once_with()
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn(BODY, err.getvalue())

    def test_composer_fails_closed_when_core_dump_hardening_fails(self):
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(
                composer,
                "disable_core_dumps",
                side_effect=composer.PlatformError("private path"),
            ),
            patch.object(composer, "list_identities") as keys,
        ):
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(composer.main([]), 3)
        keys.assert_not_called()
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("private path", err.getvalue())

    def test_external_focus_cancels_pending_cli_without_responding_to_target(self):
        from PySide6.QtWidgets import QLineEdit

        target = QLineEdit()
        self.addCleanup(target.close)
        target.show()
        self.app.processEvents()
        dialog = Composer(CHOICES, CHOICES, focus_loss_policy="cancel")
        self.prepare(dialog)
        dialog.edit_button.click()
        QTest.keyClicks(dialog.body, "shielded")
        self.assertIn("shielded", dialog.body.text())
        dialog.primary.click()  # Address the edited draft again.
        dialog.primary.click()  # Begin sealing.
        with patch.object(QApplication, "activeWindow", return_value=target):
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
                [
                    "gpg", "--no-options", "--batch", "--pinentry-mode", "loopback",
                    "--passphrase", "", "--quick-generate-key",
                    f"Test {user} <{user}@example.invalid>", "future-default", "default", "0",
                ],
                capture_output=True,
                check=True,
            )
        recipients, signers = list_identities()
        private_tmp = Path(self.home.name) / "temp"
        private_tmp.mkdir()
        os.environ["TMPDIR"] = str(private_tmp)

        def interact(dialog):
            self.prepare(dialog)
            dialog.recipients.item(1).setSelected(True)
            dialog.primary.click()
            args = dialog.process.arguments()
            self.assertEqual(
                args,
                [
                    "-P", "-m", "sealtext.worker", "seal", "--context-stdin",
                    "--signer", signers[1].fingerprint,
                    "--recipient", recipients[0].fingerprint,
                    "--recipient", recipients[1].fingerprint,
                ],
            )
            self.assertEqual(dialog.body.text(), "")
            self.wait(dialog)
            self.assertEqual(dialog.exit_code, 0)
            dialog.close()

        for copy in (False, True):
            with self.subTest(copy=copy):
                stdout, stderr = io.TextIOWrapper(io.BytesIO()), io.StringIO()
                with (
                    patch.object(Composer, "exec", interact),
                    redirect_stdout(stdout),
                    redirect_stderr(stderr),
                ):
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
                    [
                        sys.executable, "-m", "sealtext", "open", "--stdout",
                        "--expect-kind", "note", "--expect-issuer", signers[1].fingerprint,
                    ],
                    input=data,
                    capture_output=True,
                    check=True,
                )
                self.assertEqual(opened.stdout, BODY.encode())
                metadata = json.loads(
                    subprocess.check_output([sys.executable, "-m", "sealtext", "inspect"], input=data)
                )
                self.assertEqual(metadata["headers"]["target"], TARGET)
                self.assertEqual(
                    metadata["headers"]["recipient-fingerprints"],
                    ",".join(sorted(r.fingerprint for r in recipients)),
                )


if __name__ == "__main__":
    unittest.main()
